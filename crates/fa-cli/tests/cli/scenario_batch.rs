//! Native compound counterfactuals resolve dependencies inside their scenario
//! and publish only one complete retained Plan group.

use super::*;
use fa::{Book, BookKeys, Entropy};
use fgdb_types::VId;

const ACTOR: &str = "scenario-batch-owner";
const SCENARIO: &str = "forecast";

fn read_cap() -> fa_policy::Capability {
    fa_policy::Capability::embedded(fa_model::principal_vid(ACTOR), &["read"]).unwrap()
}

fn call(book: &Path, args: &[&str]) -> (i32, String, String) {
    let mut full = args.to_vec();
    full.extend(["--as", ACTOR, "--json"]);
    fa(Some(book), &full)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, out, err) = call(book, args);
    assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    doc(&out)
}

fn open(book: &Path) -> Book {
    Book::open_dir(
        book,
        BookKeys::load(&book.join("book.keys")).unwrap(),
        Entropy::production(),
    )
    .unwrap()
}

fn fixture(name: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    let dir = tmp(name)?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Compound forecast"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    ok(&book, &["scenario", "fork", SCENARIO]);
    Ok((dir, book, evidence))
}

fn entry(book: &Path, key: &str) -> VId {
    fa_model::entry_vid(
        open(book).context().book_id,
        &fa_model::principal_vid(ACTOR).0.to_le_bytes(),
        key.as_bytes(),
    )
}

fn invoice(evidence: &str, key: &str, amount: &str) -> String {
    format!(
        r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","description":"Counterfactual invoice","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1200","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#,
    )
}

fn receipt(evidence: &str, key: &str, target: VId, amount: &str) -> String {
    format!(
        r#"{{"effective_date":"2026-03-16","idempotency_key":"{key}","description":"Counterfactual receipt","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"1200","amount":"{amount} USD","settles":[{{"entry":"{:032x}","ordinal":0,"amount":"{amount} USD"}}]}}]}}"#,
        target.0,
    )
}

fn batch(dir: &Path, key: &str, members: &[String]) -> String {
    write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"idempotency_key":"{key}","intents":[{}]}}"#,
            members.join(","),
        ),
    )
}

fn assert_no_trunk_members(book: &Path, output: &Json) {
    let owner = open(book);
    let read = read_cap();
    for member in arr(output, "members") {
        let vid = VId(u128::from_str_radix(text(member, "entry"), 16).unwrap());
        assert!(owner.read_entry(&read, vid).unwrap().unwrap().is_none());
    }
}

#[test]
fn scenario_batch_runs_dependent_invoice_and_settlement_in_one_record() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-batch-dependent")?;
    let invoice_vid = entry(&book, "group-invoice");
    let path = batch(
        &dir,
        "sale-and-receipt",
        &[
            invoice(&evidence, "group-invoice", "50.00"),
            receipt(&evidence, "group-receipt", invoice_vid, "20.00"),
        ],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let trunk = ok(&book, &["tb", "--period", "FY2026-P03"]);
    let output = ok(&book, &["scenario", "run", SCENARIO, "--intent", &path]);
    assert_eq!(int(&output, "ordinal"), Some(1));
    assert_eq!(arr(&output, "members").len(), 2);
    assert_eq!(output.get("rehearsed"), Some(&Json::Bool(true)));
    assert_eq!(
        open(&book).head(&read_cap()).unwrap().unwrap().0,
        before.0 + 1
    );
    assert_no_trunk_members(&book, &output);
    assert_eq!(
        ok(&book, &["tb", "--period", "FY2026-P03"]).get("rows"),
        trunk.get("rows")
    );
    let mut owner = open(&book);
    let read = read_cap();
    let materialized = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    let view = &materialized.view;
    assert_eq!(view.intents.len(), 2);
    assert_eq!(view.intents[0].record, view.intents[1].record);
    assert_eq!(view.intents[0].recorded_at, view.intents[1].recorded_at);
    let invoice = materialized
        .book
        .read_entry(&read, invoice_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    let receipt_vid =
        VId(u128::from_str_radix(text(&arr(&output, "members")[1], "entry"), 16).unwrap());
    let receipt = materialized
        .book
        .read_entry(&read, receipt_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(
        receipt.proposal.legs[1].settles[0].target,
        invoice.entry_ref(invoice_vid)
    );
    drop(materialized);
    drop(owner);
    let items = ok(
        &book,
        &[
            "open-items",
            "--account",
            "1200",
            "--branch",
            "scenario:forecast",
        ],
    );
    let invoice_item = arr(&items, "items")
        .iter()
        .find(|item| text(item, "entry") == format!("{:032x}", invoice_vid.0))
        .expect("the hypothetical invoice remains partly open");
    assert_eq!(text(invoice_item, "original"), "50.00 USD");
    assert_eq!(text(invoice_item, "applied"), "20.00 USD");
    assert_eq!(text(invoice_item, "open"), "30.00 USD");
    Ok(())
}

#[test]
fn scenario_batch_resolves_retained_scenario_targets_instead_of_later_trunk_entries()
-> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-batch-prior-target")?;
    let invoice_vid = entry(&book, "scenario-only-invoice");
    let prior = write(
        &dir,
        "prior.json",
        &invoice(&evidence, "scenario-only-invoice", "50.00"),
    );
    ok(&book, &["post", "--scenario", SCENARIO, "--intent", &prior]);
    assert!(
        open(&book)
            .read_entry(&read_cap(), invoice_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    // The same identity exists on trunk only after the fork, with a different
    // amount and seal. Parsing must use the scenario's retained target.
    let actual = write(
        &dir,
        "actual.json",
        &invoice(&evidence, "scenario-only-invoice", "500.00"),
    );
    ok(&book, &["post", "--intent", &actual]);
    let path = batch(
        &dir,
        "apply-prior",
        &[receipt(
            &evidence,
            "apply-prior-receipt",
            invoice_vid,
            "20.00",
        )],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let output = ok(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(int(&output, "ordinal"), Some(2));
    assert_eq!(
        open(&book).head(&read_cap()).unwrap().unwrap().0,
        before.0 + 1
    );
    assert_no_trunk_members(&book, &output);
    let mut owner = open(&book);
    let read = read_cap();
    let trunk_target = owner
        .read_entry(&read, invoice_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    let materialized = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    let target = materialized
        .book
        .read_entry(&read, invoice_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_ne!(target.entry_digest, trunk_target.entry_digest);
    let receipt_vid =
        VId(u128::from_str_radix(text(&arr(&output, "members")[0], "entry"), 16).unwrap());
    let receipt = materialized
        .book
        .read_entry(&read, receipt_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(
        receipt.proposal.legs[1].settles[0].target,
        target.entry_ref(invoice_vid)
    );
    Ok(())
}

#[test]
fn scenario_batch_retries_preserve_dependent_refs_after_activity_and_discard() -> std::io::Result<()>
{
    let (dir, book, evidence) = fixture("scenario-batch-retry")?;
    let invoice_vid = entry(&book, "retry-invoice");
    let members = [
        invoice(&evidence, "retry-invoice", "50.00"),
        receipt(&evidence, "retry-receipt", invoice_vid, "20.00"),
    ];
    let path = batch(&dir, "retry-group", &members);
    let original = ok(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    let later = batch(
        &dir,
        "later-group",
        &[receipt(&evidence, "later-receipt", invoice_vid, "15.00")],
    );
    ok(&book, &["post", "--scenario", SCENARIO, "--intent", &later]);
    ok(&book, &["scenario", "discard", SCENARIO]);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let retry = ok(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("rehearsed"), Some(&Json::Bool(false)));
    for field in ["control_entry", "recorded_at", "ordinal", "members"] {
        assert_eq!(retry.get(field), original.get(field), "{field}");
    }
    for changed in [
        vec![members[1].clone(), members[0].clone()],
        vec![members[0].clone()],
        vec![
            members[0].clone(),
            receipt(&evidence, "retry-receipt", invoice_vid, "21.00"),
        ],
    ] {
        let changed = batch(&dir, "retry-group", &changed);
        let (code, out, err) = call(
            &book,
            &["batch", "--scenario", SCENARIO, "--intent", &changed],
        );
        assert_eq!(code, 6, "{out}\n{err}");
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    assert_eq!(
        open(&book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .len(),
        3
    );
    assert_no_trunk_members(&book, &original);
    Ok(())
}

#[test]
fn scenario_batch_prepares_proportional_resolution_with_authority_issued_after_its_fork()
-> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-batch-new-authority")?;
    let token_path = dir.join("current-owner.token");
    let issued = ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            ACTOR,
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "post",
            "--out",
            token_path.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    let token = fa_policy::CapabilityToken::decode(&std::fs::read(&token_path)?).unwrap();
    let mut owner = open(&book);
    assert!(owner.admit_current(token.capability()).unwrap().is_ok());
    let isolated = owner
        .materialize_scenario(&read_cap(), SCENARIO)
        .unwrap()
        .unwrap();
    assert!(
        isolated
            .book
            .admit_current(token.capability())
            .unwrap()
            .is_err(),
        "the fork must not already contain the later capability issuance"
    );
    drop(isolated);
    drop(owner);

    let hold_vid = entry(&book, "delegated-hold");
    let pending = format!(
        r#"{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"delegated-hold","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#,
    );
    let resolution = format!(
        r#"{{"class":"Resolution","effective_date":"2026-03-16","idempotency_key":"delegated-resolution","resolves":"{:032x}","disposition":"posts","proportion":{{"law":"BalancedLargestRemainder","rate":"0.37"}},"evidence":["{evidence}"]}}"#,
        hold_vid.0,
    );
    batch(&dir, "delegated-group", &[pending, resolution]);
    // Issued-token sessions admit input paths relative to their working
    // directory and cannot be accompanied by an embedded --as or --grant.
    let bound = || {
        let args = [
            "--book",
            "book",
            "--token",
            "current-owner.token",
            "batch",
            "--scenario",
            SCENARIO,
            "--intent",
            "delegated-group.json",
            "--json",
        ];
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(args)
            .env_remove("FA_BOOK")
            .output()
            .unwrap();
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        check_robot_output(&args, code, &stdout);
        (code, stdout, stderr)
    };
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = bound();
    assert_eq!(code, 0, "{out}\n{err}");
    let original = doc(&out);
    assert_eq!(original.get("rehearsed"), Some(&Json::Bool(true)));
    assert_eq!(arr(&original, "members").len(), 2);
    assert_eq!(
        open(&book).head(&read_cap()).unwrap().unwrap().0,
        before.0 + 1
    );
    let mut owner = open(&book);
    let read = read_cap();
    let materialized = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    assert!(
        materialized
            .view
            .intents
            .iter()
            .all(|member| member.capability == *token.capability())
    );
    let hold = materialized
        .book
        .read_entry(&read, hold_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    let resolution_vid =
        VId(u128::from_str_radix(text(&arr(&original, "members")[1], "entry"), 16).unwrap());
    let resolution = materialized
        .book
        .read_entry(&read, resolution_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(
        resolution.proposal.pending.as_ref().unwrap().resolution_of,
        Some(hold.entry_ref(hold_vid))
    );
    let expected =
        fa_money::Amount::parse("18.50 USD", &materialized.book.context().units).unwrap();
    assert!(
        resolution
            .proposal
            .legs
            .iter()
            .all(|leg| leg.amount == expected)
    );
    drop(materialized);
    drop(owner);
    assert_no_trunk_members(&book, &original);
    ok(&book, &["scenario", "discard", SCENARIO]);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = bound();
    assert_eq!(code, 0, "{out}\n{err}");
    let retry = doc(&out);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("control_entry"), original.get("control_entry"));
    assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);

    ok(
        &book,
        &[
            "capability",
            "revoke",
            "--commitment",
            text(&issued, "commitment"),
            "--grant",
            "issue_capability",
            "--yes",
        ],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = bound();
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-023");
    assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    Ok(())
}

#[test]
fn scenario_batch_late_refusal_keeps_the_complete_group_out_of_history() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-batch-late-refusal")?;
    let invoice_vid = entry(&book, "unretained-invoice");
    let invalid = receipt(&evidence, "bad-later-receipt", invoice_vid, "20.00").replacen(
        "20.00 USD",
        "19.00 USD",
        1,
    );
    let path = batch(
        &dir,
        "refused-group",
        &[invoice(&evidence, "unretained-invoice", "50.00"), invalid],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(text(&doc(&out), "message").contains("intent #2"), "{out}");
    let mut owner = open(&book);
    assert_eq!(owner.head(&read_cap()).unwrap().unwrap(), before);
    assert!(
        owner
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    assert!(
        owner
            .read_entry(&read_cap(), invoice_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(
        owner
            .materialize_scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn scenario_batch_refuses_unsupported_sources_and_ambiguous_outer_modes() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-batch-input-boundaries")?;
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    for (index, unsupported) in [
        r#"{"fx":{}}"#,
        r#"{"external_subledger":"D:not-a-document"}"#,
        r#"{"review":"not-hex","review_digest":"not-a-digest"}"#,
    ]
    .iter()
    .enumerate()
    {
        let path = batch(
            &dir,
            &format!("unsupported-{index}"),
            &[
                invoice(&evidence, "unretained-first", "50.00"),
                (*unsupported).into(),
            ],
        );
        let (code, out, err) = call(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
        assert_eq!(code, 2, "{out}\n{err}");
        assert!(
            text(&doc(&out), "message").contains("batch member 1"),
            "{out}"
        );
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    let valid = batch(
        &dir,
        "valid-group",
        &[invoice(&evidence, "valid-first", "50.00")],
    );
    let plan = dir.join("must-not-create.plan");
    let plan_arg = plan.display().to_string();
    for suffix in [
        vec!["--draft", "other"],
        vec!["--dry-run"],
        vec!["--plan-out", plan_arg.as_str()],
        vec!["--evidence", evidence.as_str()],
        vec!["--event", "unexpected-event"],
        vec!["--scenario", "other"],
    ] {
        let mut args = vec!["batch", "--scenario", SCENARIO, "--intent", &valid];
        args.extend(suffix);
        let (code, out, err) = call(&book, &args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    assert!(!plan.exists());
    let (code, out, err) = fa(
        Some(&book),
        &[
            "batch",
            "--scenario",
            SCENARIO,
            "--intent",
            &valid,
            "--as",
            "another-scenario-owner",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    for malformed in [
        r#"{"idempotency_key":"empty","intents":[]}"#.to_string(),
        format!(
            r#"{{"idempotency_key":"{}","intents":[{{}}]}}"#,
            "x".repeat(fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES + 1)
        ),
        r#"{"idempotency_key":"bad-member","intents":[0]}"#.to_string(),
        r#"{"idempotency_key":"unknown-field","intents":[{}],"effective_date":"2026-03-15"}"#
            .to_string(),
    ] {
        let path = write(&dir, "malformed.json", &malformed);
        let (code, out, err) = call(&book, &["scenario", "run", SCENARIO, "--intent", &path]);
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    assert!(
        open(&book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    Ok(())
}

#[test]
fn single_receipt_uses_the_scenario_invoice_and_retries_after_discard() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-single-receipt")?;
    let target = entry(&book, "shared-number");
    let hypothetical = write(
        &dir,
        "hypothetical.json",
        &invoice(&evidence, "shared-number", "50.00"),
    );
    let actual = write(
        &dir,
        "actual.json",
        &invoice(&evidence, "shared-number", "500.00"),
    );
    ok(
        &book,
        &["post", "--scenario", SCENARIO, "--intent", &hypothetical],
    );
    ok(&book, &["post", "--intent", &actual]);
    let path = write(
        &dir,
        "single.json",
        &receipt(&evidence, "receipt", target, "20.00"),
    );
    let run = ok(&book, &["scenario", "run", SCENARIO, "--intent", &path]);
    let receipt_vid = VId(u128::from_str_radix(text(&run, "entry"), 16).unwrap());
    let mut owner = open(&book);
    let read = read_cap();
    assert!(
        owner
            .read_entry(&read, receipt_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    let actual = owner.read_entry(&read, target).unwrap().unwrap().unwrap().0;
    let scratch = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    let hypothetical = scratch
        .book
        .read_entry(&read, target)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_ne!(actual.entry_digest, hypothetical.entry_digest);
    let settled = scratch
        .book
        .read_entry(&read, receipt_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(
        settled.proposal.legs[1].settles[0].target,
        hypothetical.entry_ref(target)
    );
    drop(scratch);
    drop(owner);

    let later = write(
        &dir,
        "later.json",
        &invoice(&evidence, "after-fork", "100.00"),
    );
    ok(&book, &["post", "--intent", &later]);
    let unknown = write(
        &dir,
        "unknown.json",
        &receipt(&evidence, "excluded", entry(&book, "after-fork"), "20.00"),
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(
        &book,
        &["post", "--scenario", SCENARIO, "--intent", &unknown],
    );
    assert_ne!(code, 0, "{out}\n{err}");
    assert_eq!(before, open(&book).head(&read_cap()).unwrap().unwrap());

    ok(&book, &["scenario", "discard", SCENARIO]);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let retry = ok(&book, &["post", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("control_entry"), run.get("control_entry"));
    assert_eq!(before, open(&book).head(&read_cap()).unwrap().unwrap());
    Ok(())
}

#[test]
fn single_resolution_returns_the_entry_created_from_the_scenario_hold() -> std::io::Result<()> {
    let (dir, book, evidence) = fixture("scenario-single-resolution")?;
    let pending = format!(
        r#"{{"class":"Pending","effective_date":"2026-03-15","idempotency_key":"hold","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#,
    );
    let pending = write(&dir, "hold.json", &pending);
    let hold = ok(
        &book,
        &["post", "--scenario", SCENARIO, "--intent", &pending],
    );
    let target = text(&hold, "entry");
    let resolution = format!(
        r#"{{"class":"Resolution","effective_date":"2026-03-16","idempotency_key":"release","resolves":"{target}","disposition":"posts","amount":"20.00 USD","evidence":["{evidence}"]}}"#,
    );
    let resolution = write(&dir, "resolution.json", &resolution);
    let args = ["post", "--scenario", SCENARIO, "--intent", &resolution];
    let posted = ok(&book, &args);
    let expected = fa_journal::rows::resolution_vid(VId(u128::from_str_radix(target, 16).unwrap()));
    assert_eq!(text(&posted, "entry"), format!("{:032x}", expected.0));
    let mut owner = open(&book);
    let read = read_cap();
    assert!(
        owner
            .read_entry(&read, expected)
            .unwrap()
            .unwrap()
            .is_none()
    );
    let scratch = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    let resolved = scratch
        .book
        .read_entry(&read, expected)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(resolved.proposal.legs[0].amount.mantissa, 2_000);
    drop(scratch);
    drop(owner);
    let retry = ok(&book, &args);
    assert_eq!(retry.get("entry"), posted.get("entry"));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    Ok(())
}

fn fx_rate(
    dir: &Path,
    book: &Path,
    key: &str,
    purpose: &str,
    date: &str,
    numerator: &str,
) -> String {
    let path = write(
        dir,
        &format!("{key}.json"),
        &format!(
            r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"10","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1,"purpose":"{purpose}","source":"scenario fixture {key}"}}"#,
        ),
    );
    let added = ok(book, &["fx", "rate", "add", "--from-json", &path]);
    format!("D:{}", text(&added, "oid"))
}

fn fx_fixture(name: &str) -> std::io::Result<(PathBuf, PathBuf, String, String, String)> {
    let dir = tmp(name)?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Foreign forecast"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"EUR"},{"code":"2990","name":"Conversion","type":"Liability","unit":"any-currency"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let spot = fx_rate(&dir, &book, "spot", "spot_close", "2026-03-15", "11");
    let settlement = fx_rate(&dir, &book, "settlement", "settlement", "2026-03-16", "13");
    ok(&book, &["scenario", "fork", SCENARIO]);
    Ok((dir, book, evidence, spot, settlement))
}

fn fx_invoice(evidence: &str, key: &str, rate: &str, amount: &str) -> String {
    format!(
        r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","description":"Foreign counterfactual invoice","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1200","amount":"{amount} EUR"}},{{"side":"credit","account":"4000","amount":"{amount} EUR"}}],"fx":{{"law":"SpotClose","rates":["{rate}"]}}}}"#,
    )
}

fn fx_receipt(
    evidence: &str,
    key: &str,
    rate: &str,
    target: VId,
    foreign: &str,
    cash: &str,
) -> String {
    format!(
        r#"{{"effective_date":"2026-03-16","idempotency_key":"{key}","description":"Foreign counterfactual cash","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"{cash} USD"}},{{"side":"credit","account":"1200","amount":"{foreign} EUR","settles":[{{"entry":"{:032x}","ordinal":0,"amount":"{foreign} EUR"}}]}}],"fx":{{"law":"SettlementCarryingBasis","rates":["{rate}"],"conversion_account":"2990","realized_fx_account":"4900"}}}}"#,
        target.0,
    )
}

#[test]
fn scenario_fx_batch_values_invoice_and_sequential_carrying_relief_atomically()
-> std::io::Result<()> {
    let (dir, book, evidence, spot, settlement) = fx_fixture("scenario-fx-dependent")?;
    let invoice_vid = entry(&book, "foreign-invoice");
    let members = [
        fx_invoice(&evidence, "foreign-invoice", &spot, "100.00"),
        fx_receipt(
            &evidence,
            "foreign-first",
            &settlement,
            invoice_vid,
            "33.33",
            "43.33",
        ),
        fx_receipt(
            &evidence,
            "foreign-second",
            &settlement,
            invoice_vid,
            "33.33",
            "43.33",
        ),
        fx_receipt(
            &evidence,
            "foreign-final",
            &settlement,
            invoice_vid,
            "33.34",
            "43.34",
        ),
    ];
    let path = batch(&dir, "foreign-round-trip", &members);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let output = ok(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(int(&output, "ordinal"), Some(1));
    assert_eq!(arr(&output, "members").len(), 4);
    assert_eq!(
        open(&book).head(&read_cap()).unwrap().unwrap().0,
        before.0 + 1
    );
    assert_no_trunk_members(&book, &output);
    let mut owner = open(&book);
    let read = read_cap();
    let scratch = owner
        .materialize_scenario(&read, SCENARIO)
        .unwrap()
        .unwrap();
    assert!(
        scratch
            .view
            .intents
            .iter()
            .all(|intent| intent.record == scratch.view.intents[0].record)
    );
    let invoice = scratch
        .book
        .read_entry(&read, invoice_vid)
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(invoice.proposal.legs[0].amount.mantissa, 10_000);
    assert_eq!(
        invoice.proposal.legs[0].base_amount.unwrap().mantissa,
        11_000
    );
    // Repeated partial relief carries its own rounding remainder forward;
    // the final 33.34 EUR closes the last 36.68 USD, not a freshly valued
    // 36.67 USD computed against the original unconsumed invoice.
    for (index, expected_base) in [3_666, 3_666, 3_668].into_iter().enumerate() {
        let member = &arr(&output, "members")[index + 1];
        let vid = VId(u128::from_str_radix(text(member, "entry"), 16).unwrap());
        let receipt = scratch
            .book
            .read_entry(&read, vid)
            .unwrap()
            .unwrap()
            .unwrap()
            .0;
        let applying = receipt
            .proposal
            .legs
            .iter()
            .find(|leg| !leg.settles.is_empty())
            .unwrap();
        assert_eq!(applying.settles[0].target, invoice.entry_ref(invoice_vid));
        assert_eq!(applying.base_amount.unwrap().mantissa, expected_base);
        assert_eq!(
            receipt.proposal.base_totals.as_ref().unwrap().fx_law_oid,
            fa::FxLawId::SettlementCarryingBasis.oid()
        );
    }
    drop(scratch);
    drop(owner);
    let functional = ok(
        &book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P03",
            "--branch",
            "scenario:forecast",
        ],
    );
    let net = |account: &str| {
        text(
            arr(&functional, "rows")
                .iter()
                .find(|row| text(row, "account") == account)
                .expect("functional account"),
            "net",
        )
    };
    assert_eq!(net("1000"), "130.00 USD");
    assert_eq!(net("1200"), "0.00 USD");
    assert_eq!(net("2990"), "0.00 USD");
    assert_eq!(net("4000"), "-110.00 USD");
    assert_eq!(net("4900"), "-20.00 USD");
    assert_eq!(functional.get("balanced"), Some(&Json::Bool(true)));

    // Later real activity under the same invoice identity cannot select a
    // different carrying basis or EntryRef when this group is retried.
    let actual = write(
        &dir,
        "actual-invoice.json",
        &fx_invoice(&evidence, "foreign-invoice", &spot, "500.00"),
    );
    ok(&book, &["post", "--intent", &actual]);
    let later = batch(
        &dir,
        "later-foreign-group",
        &[fx_invoice(
            &evidence,
            "later-foreign-invoice",
            &spot,
            "9.00",
        )],
    );
    ok(&book, &["post", "--scenario", SCENARIO, "--intent", &later]);
    ok(&book, &["scenario", "discard", SCENARIO]);
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let retry = ok(&book, &["scenario", "run", SCENARIO, "--intent", &path]);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("rehearsed"), Some(&Json::Bool(false)));
    for field in ["control_entry", "recorded_at", "ordinal", "members"] {
        assert_eq!(retry.get(field), output.get(field), "{field}");
    }
    assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    let mut reordered = members.to_vec();
    reordered.swap(1, 2);
    let mut changed = members.to_vec();
    changed[0] = fx_invoice(&evidence, "foreign-invoice", &spot, "101.00");
    for changed in [reordered, members[..3].to_vec(), changed] {
        let changed = batch(&dir, "foreign-round-trip", &changed);
        let (code, out, err) = call(
            &book,
            &["batch", "--scenario", SCENARIO, "--intent", &changed],
        );
        assert_ne!(code, 0, "{out}\n{err}");
        assert_eq!(open(&book).head(&read_cap()).unwrap().unwrap(), before);
    }
    Ok(())
}

#[test]
fn scenario_fx_batch_late_overapplication_publishes_no_invoice_or_receipt() -> std::io::Result<()> {
    let (dir, book, evidence, spot, settlement) = fx_fixture("scenario-fx-late-refusal")?;
    let target = entry(&book, "unretained-foreign-invoice");
    let path = batch(
        &dir,
        "foreign-overapplication",
        &[
            fx_invoice(&evidence, "unretained-foreign-invoice", &spot, "100.00"),
            fx_receipt(
                &evidence,
                "unretained-foreign-first",
                &settlement,
                target,
                "33.33",
                "43.33",
            ),
            fx_receipt(
                &evidence,
                "unretained-foreign-second",
                &settlement,
                target,
                "80.00",
                "104.00",
            ),
        ],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(
        text(&doc(&out), "message").contains("batch member 2"),
        "{out}"
    );
    let owner = open(&book);
    assert_eq!(owner.head(&read_cap()).unwrap().unwrap(), before);
    assert!(
        owner
            .read_entry(&read_cap(), target)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(
        owner
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    Ok(())
}

#[test]
fn scenario_fx_batch_refuses_rates_added_after_the_fork_without_retaining_a_prefix()
-> std::io::Result<()> {
    let (dir, book, evidence, spot, _) = fx_fixture("scenario-fx-fork-rates")?;
    let later = fx_rate(
        &dir,
        &book,
        "after-fork-rate",
        "spot_close",
        "2026-03-15",
        "19",
    );
    let path = batch(
        &dir,
        "foreign-late-rate",
        &[
            fx_invoice(&evidence, "valid-foreign-first", &spot, "100.00"),
            fx_invoice(&evidence, "invalid-foreign-second", &later, "100.00"),
        ],
    );
    let before = open(&book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(&book, &["batch", "--scenario", SCENARIO, "--intent", &path]);
    assert_ne!(code, 0, "{out}\n{err}");
    assert!(
        text(&doc(&out), "message").contains("batch member 1"),
        "{out}"
    );
    let owner = open(&book);
    assert_eq!(owner.head(&read_cap()).unwrap().unwrap(), before);
    assert!(
        owner
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    Ok(())
}
