//! Binary-level regression tests for the agent contract (plan §15.3; fa-coa
//! examples): exit codes per refusal, stdout data / stderr diagnostics, empty
//! results exit 0, bare `fa` prints triage, typos get a suggestion.
//!
//! Every call that passes `--json` is also a robot-schema conformance check:
//! each stdout line must match its event's schema in `registries/verbs.toml`
//! (what `fa robot-docs schema` prints), a success emits no error event, and
//! a failure emits exactly one, last, carrying the process's exit code.
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

fn book_head(book: &fa::Book) -> fgdb_types::CommitSeq {
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&read_cap).unwrap().unwrap()
}

#[test]
fn closed_pipes_preserve_refusals_and_report_incomplete_successes() -> std::io::Result<()> {
    let invalid = ["no-such-command", "--json"];
    for (args, expected) in [
        (&["help", "--json"][..], 5),
        (&["--help"], 5),
        (&["--version", "--json"], 5),
        (&invalid, 2),
    ] {
        let (reader, writer) = std::io::pipe()?;
        drop(reader);
        let run = Command::new(env!("CARGO_BIN_EXE_fa"))
            .env_remove("FA_TOKEN")
            .env_remove("FA_BOOK")
            .args(args)
            .stdout(writer)
            .output()?;
        let err = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(expected), "{err}");
        assert!(
            err.contains("incomplete stdout") && !err.contains("panicked"),
            "{err}"
        );
    }
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    let run = Command::new(env!("CARGO_BIN_EXE_fa"))
        .env_remove("FA_TOKEN")
        .env_remove("FA_BOOK")
        .args(invalid)
        .stderr(writer)
        .output()?;
    assert_eq!(run.status.code(), Some(2));
    assert_eq!(
        check_robot_output(&invalid, 2, &String::from_utf8_lossy(&run.stdout)),
        ["error"]
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn invalid_argument_bytes_are_refused_without_echoing_the_value() -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let run = Command::new(env!("CARGO_BIN_EXE_fa"))
        .env_remove("FA_TOKEN")
        .env_remove("FA_BOOK")
        .arg("help")
        .arg(std::ffi::OsStr::from_bytes(b"private-value\xff"))
        .arg("--json")
        .output()?;
    assert_eq!(run.status.code(), Some(2));
    let out = String::from_utf8_lossy(&run.stdout);
    assert_eq!(check_robot_output(&["help", "--json"], 2, &out), ["error"]);
    assert!(out.contains("argument 2") && out.contains("UTF-8"), "{out}");
    for stream in [&run.stdout, &run.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("private-value"));
    }
    Ok(())
}

/// fa-l93 D13: an identical `fa period <t> --key K` retry is the recorded
/// outcome (exit 0, one `recorded` event naming the same control entry);
/// without the key, the second open is the state machine's refusal.
#[test]
fn an_identical_period_transition_retry_is_the_recorded_outcome() -> std::io::Result<()> {
    let dir = tmp("transition-retry")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Retry Co", "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let open = [
        "period",
        "open",
        "FY2026-P03",
        "--key",
        "open-p03",
        "--json",
    ];
    let first = ok(&open);
    assert_eq!(
        field(&first, "event"),
        Some("period_transitioned"),
        "{first}"
    );
    let entry = field(&first, "control_entry")
        .unwrap_or_default()
        .to_string();
    assert_eq!(entry.len(), 32, "{first}");
    let again = ok(&open);
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    assert_eq!(field(&again, "vid"), Some(entry.as_str()), "{again}");
    assert_eq!(
        field(&again, "recorded_at"),
        field(&first, "recorded_at"),
        "{again}"
    );
    let (code, out, _) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(code, 7, "a keyless second open is a new request: {out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-040\""), "{out}");

    let closed = ok(&["period", "soft-close", "FY2026-P03", "--json"]);
    assert_eq!(field(&closed, "event"), Some("period_transitioned"));
    assert_eq!(text(&doc(&closed), "to"), "SoftClosed");
    let original = ok(&open);
    assert_eq!(field(&original, "event"), Some("recorded"), "{original}");
    assert_eq!(field(&original, "vid"), Some(entry.as_str()), "{original}");
    assert_eq!(
        int(&doc(&original), "recorded_at"),
        int(&doc(&first), "recorded_at")
    );
    assert_eq!(field(&original, "known_at"), field(&closed, "known_at"));
    let verified = doc(&ok(&["verify", "periods", "--json"]));
    assert_eq!(int(&verified, "transitions_checked"), Some(2));
    Ok(())
}

#[test]
fn a_reopened_period_can_soft_close_again_with_its_default_key() -> std::io::Result<()> {
    use asupersync::{Budget, runtime::RuntimeBuilder};
    use fa::{Book, BookKeys, Entropy};
    use fa_model::{Id128, period_vid, symbols::property, symbols::relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::{CanonicalScalar, context::PurposeContexts, ids::DatabaseSecurityNamespaceId};

    let dir = tmp("reopen-reclose")?;
    let book = dir.join("book");
    let keys = BookKeys::for_development(95);
    let calendar = fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap();
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        fa_journal::BookSpec {
            book_id: Id128([95; 16]),
            name: "Reclose Co".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(95),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let ok = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (exit, out, err) = fa(Some(&book), &argv);
        eprintln!(
            "argv={argv:?} exit={exit} event={:?} refusal={:?} known_at={:?}",
            field(&out, "event"),
            field(&out, "refusal_id"),
            field(&out, "known_at"),
        );
        assert_eq!(exit, 0, "{out}\n{err}");
        out
    };
    ok(&["period", "create", "--fiscal-year", "2026"]);
    let period = "FY2026-P03";
    ok(&["period", "open", period]);
    let first = ok(&["period", "soft-close", period]);
    assert_eq!(field(&first, "event"), Some("period_transitioned"));

    let plan = dir.join("reopen.plan");
    let plan = plan.to_str().expect("UTF-8 scratch plan path");
    let prepare = [
        "period",
        "reopen",
        period,
        "--to",
        "open",
        "--reason",
        "LateTransactions",
    ];
    let mut prepare_file = prepare.to_vec();
    prepare_file.extend(["--plan-out", plan]);
    let reviewed = ok(&prepare_file);
    let digest = field(&reviewed, "proposal_digest").expect("reopen proposal digest");
    let approval = ok(&[
        "approve",
        "--proposal",
        digest,
        "--as",
        "reopen-reviewer",
        "--sign-key",
        &signing_key(&book, "reopen-reviewer"),
    ]);
    let approval = field(&approval, "approval_vid").expect("independent approval");

    // Publishing the approval moves the journal frontier but not the period
    // version. A fresh plan retains the transition key.
    let fresh = dir.join("reopen-after-approval.plan");
    let fresh = fresh.to_str().expect("UTF-8 scratch plan path");
    let mut inspect = prepare.to_vec();
    inspect.extend(["--plan-out", fresh]);
    ok(&inspect);
    let original_plan = fa_journal::TransitionPlan::decode(&std::fs::read(plan)?).unwrap();
    let fresh_plan = fa_journal::TransitionPlan::decode(&std::fs::read(fresh)?).unwrap();
    assert_eq!(original_plan.idempotency_key, fresh_plan.idempotency_key);
    let reopen = [
        "period",
        "reopen",
        period,
        "--to",
        "open",
        "--plan",
        plan,
        "--approval",
        approval,
        "--yes",
    ];
    let reopened = ok(&reopen);
    assert_eq!(field(&reopened, "event"), Some("period_transitioned"));
    assert_eq!(text(&doc(&reopened), "to"), "Open");
    let retry = ok(&reopen);
    assert_eq!(field(&retry, "event"), Some("recorded"));
    assert_eq!(field(&retry, "vid"), field(&reopened, "control_entry"));
    assert_eq!(field(&retry, "known_at"), field(&reopened, "known_at"));

    let second = ok(&["period", "soft-close", period]);
    assert_eq!(field(&second, "event"), Some("period_transitioned"));
    assert_ne!(
        field(&second, "control_entry"),
        field(&first, "control_entry")
    );
    assert_eq!(text(&doc(&second), "to"), "SoftClosed");
    assert_eq!(
        int(&doc(&second), "recorded_at"),
        int(&doc(&reopened), "recorded_at").map(|seq| seq + 1)
    );
    let verified = doc(&ok(&["verify", "periods"]));
    assert_eq!(int(&verified, "transitions_checked"), Some(4));
    assert_eq!(int(&verified, "approvals_checked"), Some(1));
    assert_eq!(int(&verified, "unsigned_approvals"), Some(0));
    // `--as` acts under a capability of the program's own, never journaled.
    assert_eq!(int(&verified, "unissued_approvals"), Some(1));
    let checked_period = arr(&verified, "periods")
        .iter()
        .find(|p| text(p, "code") == period)
        .expect("verified period");
    assert_eq!(text(checked_period, "stored_state"), "SoftClosed");
    assert_eq!(text(checked_period, "refolded_state"), "SoftClosed");
    assert_eq!(int(checked_period, "transitions"), Some(4));

    let other_open_period = "FY2026-P05";
    ok(&["period", "open", other_open_period]);
    let mut preview = prepare.to_vec();
    preview.push("--dry-run");
    let preview_key = |out: &str| {
        assert_eq!(field(out, "event"), Some("period_plan"));
        let report = doc(out);
        assert_eq!(text(&report, "from"), "SoftClosed");
        assert_eq!(text(&report, "to"), "Open");
        let bytes = text(&report, "bytes");
        assert_eq!(bytes.len() % 2, 0);
        let plan_bytes: Vec<_> = (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
            .collect();
        fa_journal::TransitionPlan::decode(&plan_bytes)
            .unwrap()
            .idempotency_key
    };
    let current_key = preview_key(&ok(&preview));
    assert_ne!(current_key, original_plan.idempotency_key);

    // A malformed row outside both transitions' reach still breaks the
    // inventory, but must not prevent a preview, saved retry or new close.
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &cx.commit(),
            &book.join("store"),
            DatabaseKeys::new([95; 32], DatabaseSecurityNamespaceId([96; 32]), [97; 32]),
        ))
        .unwrap();
    let mut damage = WriteBatch::new(relation::IN_BOOK);
    damage.set_vertex_property(
        period_vid(&calendar.id, "FY2026-P04"),
        property::PERIOD_KIND,
        Some(CanonicalScalar::Int(99)),
    );
    let damaged_at = runtime.block_on(db.write(&cx.commit(), damage)).unwrap();
    drop(db);
    let (exit, out, err) = fa(Some(&book), &["period", "list", "--json"]);
    assert_eq!(exit, 5, "{out}\n{err}");
    assert_eq!(preview_key(&ok(&preview)), current_key);
    let retry_after_damage = ok(&reopen);
    assert_eq!(field(&retry_after_damage, "event"), Some("recorded"));
    assert_eq!(
        field(&retry_after_damage, "vid"),
        field(&reopened, "control_entry")
    );
    assert_eq!(
        int(&doc(&retry_after_damage), "recorded_at"),
        int(&doc(&reopened), "recorded_at")
    );
    let handle = Book::open_dir(&book, keys, Entropy::deterministic(95)).unwrap();
    assert_eq!(book_head(&handle), damaged_at);
    drop(handle);
    let direct = ok(&["period", "soft-close", other_open_period]);
    assert_eq!(field(&direct, "event"), Some("period_transitioned"));
    assert_eq!(text(&doc(&direct), "to"), "SoftClosed");
    assert_eq!(
        int(&doc(&direct), "recorded_at"),
        Some(i128::from(damaged_at.0) + 1)
    );
    Ok(())
}

#[test]
fn durable_refusal_binds_exact_intent_across_reopen_without_posting() -> std::io::Result<()> {
    let dir = tmp("durable-refusal")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}: {out} {err}");
        out
    };
    ok(&["book", "create", "--name", "Keys", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let intent = |date: &str, key: &str, credit: &str| {
        format!(
            r#"{{"effective_date":"{date}","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1000","amount":"{credit} USD"}}]}}"#
        )
    };
    let march = "2026-03-15";
    let bad = write(&dir, "bad.json", &intent(march, "rent", "9.99"));
    let changed = write(&dir, "changed.json", &intent(march, "rent", "10.00"));
    let fresh = write(&dir, "fresh.json", &intent(march, "corrected", "10.00"));
    let batch = write(
        &dir,
        "batch.json",
        &format!(
            r#"{{"idempotency_key":"batch","intents":[{}]}}"#,
            intent(march, "corrected", "10.00")
        ),
    );
    let head = || {
        let info = ok(&["book", "info", "--json"]);
        let line = json::parse(info.trim()).unwrap();
        int(line.get("coordinate").unwrap(), "known_at").unwrap()
    };
    let before = head();
    let submit = |file: &str, extra: &[&str], exit| {
        let mut args = vec!["post", "--intent", file, "--json"];
        args.extend_from_slice(extra);
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, exit, "{args:?}: {out} {err}");
        doc(&out)
    };
    let record = ["--record-refusal"];
    let plain = submit(&bad, &[], 3);
    assert_eq!(text(&plain, "refusal_id"), "FA-REF-001");
    assert_eq!(plain.get("detail"), Some(&Json::Null));
    for other in [
        &["--dry-run"][..],
        &["--review-only"],
        &["--draft", "draft"],
        &["--scenario", "s"],
        &["--balancing", "0"],
    ] {
        let mut flags = record.to_vec();
        flags.extend_from_slice(other);
        submit(&bad, &flags, 2);
    }
    submit(&batch, &record, 2);
    assert_eq!(head(), before);

    let first = submit(&bad, &record, 3);
    let seq = head();
    assert!(seq > before);
    let receipt = first.get("detail").unwrap();
    assert_eq!(text(&first, "refusal_id"), "FA-REF-001");
    assert_eq!(text(receipt, "outcome_vid").len(), 32);
    assert_eq!(int(receipt, "recorded_at"), Some(seq));
    assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(false)));
    let retry = submit(&bad, &record, 3);
    assert_eq!(text(&retry, "message"), text(&first, "message"));
    let repeated = retry.get("detail").unwrap();
    assert_eq!(repeated.get("outcome_vid"), receipt.get("outcome_vid"));
    assert_eq!(int(repeated, "recorded_at"), Some(seq));
    assert_eq!(repeated.get("already_recorded"), Some(&Json::Bool(true)));
    for flags in [&record[..], &[]] {
        let conflict = submit(&changed, flags, 6);
        assert_eq!(text(&conflict, "refusal_id"), "FA-REF-032");
        assert!(!conflict.render().contains(text(receipt, "outcome_vid")));
    }
    assert_eq!(head(), seq);
    let posted = submit(&fresh, &record, 0);
    let after = head();
    assert!(after > seq);
    let replay = submit(&fresh, &record, 0);
    assert_eq!(text(&replay, "vid"), text(&posted, "vid"));
    assert_eq!(head(), after);

    // Opening a period after recording a safety refusal cannot
    // turn a retry into an unrequested posting.
    let april = write(&dir, "april.json", &intent("2026-04-15", "future", "10.00"));
    let future = submit(&april, &record, 7);
    assert_eq!(text(&future, "refusal_id"), "FA-REF-010");
    let original = future.get("detail").unwrap();
    assert_eq!(int(original, "recorded_at"), Some(head()));
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let opened = head();
    let no_receipt = submit(&april, &[], 7);
    assert_eq!(text(&no_receipt, "refusal_id"), "FA-REF-010");
    assert_eq!(no_receipt.get("detail"), Some(&Json::Null));
    let held = submit(&april, &record, 7);
    assert_eq!(text(&held, "refusal_id"), "FA-REF-010");
    let recovered = held.get("detail").unwrap();
    assert_eq!(recovered.get("outcome_vid"), original.get("outcome_vid"));
    assert_eq!(recovered.get("recorded_at"), original.get("recorded_at"));
    assert_eq!(recovered.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(head(), opened);
    ok(&["verify", "book", "--json"]);
    Ok(())
}

/// fa-nl7: `fa post --intent` with a PostBatch intent commits every member
/// in one commit; an identical retry is the recorded outcome; the same key
/// with other members is a conflict (exit 6); a refused member names its
/// index and nothing of the batch is posted.
#[test]
fn a_batch_intent_posts_atomically_and_its_retry_is_the_recorded_outcome() -> std::io::Result<()> {
    let dir = tmp("batch-intent")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Batch Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let member = |key: &str, amount: &str| {
        format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
        )
    };
    let batch = |key: &str, members: &[String]| {
        format!(
            r#"{{"idempotency_key":"{key}","intents":[{}]}}"#,
            members.join(",")
        )
    };
    let path = write(
        &dir,
        "batch.json",
        &batch("b1", &[member("m1", "10.00"), member("m2", "20.00")]),
    );
    let posted = ok(&["post", "--intent", &path, "--json"]);
    eprintln!("batch intent: {posted}");
    assert_eq!(field(&posted, "event"), Some("batch_posted"), "{posted}");
    let data = doc(&posted);
    assert_eq!(
        data.get("already_recorded"),
        Some(&Json::Bool(false)),
        "{posted}"
    );
    assert_eq!(arr(&data, "members").len(), 2, "{posted}");
    let recorded_at = int(&data, "recorded_at");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(tb.contains("30.00 USD"), "both members folded: {tb}");

    let again = ok(&["post", "--intent", &path, "--json"]);
    let data = doc(&again);
    assert_eq!(
        data.get("already_recorded"),
        Some(&Json::Bool(true)),
        "{again}"
    );
    assert_eq!(int(&data, "recorded_at"), recorded_at, "{again}");

    let changed = write(&dir, "changed.json", &batch("b1", &[member("m3", "5.00")]));
    let (code, out, _) = fa(Some(&book), &["post", "--intent", &changed, "--json"]);
    assert_eq!(code, 6, "same key, other members: {out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-032\""), "{out}");

    let refused = write(
        &dir,
        "refused.json",
        &batch(
            "b2",
            &[
                member("m4", "1.00"),
                member("m5", "1.00").replace("6000", "9999"),
            ],
        ),
    );
    let (code, out, _) = fa(Some(&book), &["post", "--intent", &refused, "--json"]);
    eprintln!("batch intent refused: {code} {out}");
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("batch member 1"), "{out}");
    let tb_after = ok(&["tb", "--period", "FY2026-P03", "--json"]);
    assert!(
        !tb_after.contains("31.00 USD"),
        "member 0 was not posted: {tb_after}"
    );
    Ok(())
}

/// An invoice and its application can be reviewed before either exists.
/// The complete portable plan survives a refused later-member rehearsal,
/// commits in one publication, and recognizes the same bytes on retry.
#[test]
fn retained_fx_settlements_use_the_existing_atomic_batch_cli_and_exact_retry() -> std::io::Result<()>
{
    retained_fx_cli_workflow(RetainedFxFlow::Batch)
}

#[test]
fn retained_fx_group_posts_one_entry_and_one_reversal_after_cold_plan_retry() -> std::io::Result<()>
{
    retained_fx_cli_workflow(RetainedFxFlow::DirectGroup)
}

#[test]
fn retained_fx_group_review_preserves_unused_targets_approval_and_cold_retry() -> std::io::Result<()>
{
    retained_fx_cli_workflow(RetainedFxFlow::ReviewedGroup)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedFxFlow {
    Batch,
    DirectGroup,
    ReviewedGroup,
}

fn retained_fx_cli_workflow(flow: RetainedFxFlow) -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let group = flow != RetainedFxFlow::Batch;
    let reviewed_group = flow == RetainedFxFlow::ReviewedGroup;
    let dir = tmp("independent-fx-batch")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Atomic FX Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"EUR"},{"code":"2990","name":"Conversion","type":"Liability","unit":"any-currency"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let mut rates = Vec::new();
    for (purpose, numerator) in [("spot_close", "12"), ("settlement", "15")] {
        let path = write(
            &dir,
            &format!("{purpose}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-10","retrieved_at_ns":1,"purpose":"{purpose}","source":"explicit CLI fixture evidence"}}"#
            ),
        );
        let added = doc(&ok(&["fx", "rate", "add", "--from-json", &path]));
        rates.push(text(&added, "oid").to_string());
    }
    let mut targets = Vec::new();
    for key in ["first-fx-invoice", "second-fx-invoice"]
        .into_iter()
        .chain(reviewed_group.then_some("unused-fx-invoice"))
    {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1200","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                rates[0]
            ),
        );
        let posted = doc(&ok(&["post", "--intent", &path]));
        targets.push(text(&posted, "vid").to_string());
    }
    let member = |key: &str, target: &str, native: &str, cash: &str| {
        format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"{key}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"{cash} USD"}},{{"side":"credit","account":"1200","amount":"{native} EUR","settles":[{{"entry":"{target}","ordinal":0,"amount":"{native} EUR"}}]}}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{}"],"conversion_account":"2990","realized_fx_account":"4900"}}}}"#,
            rates[1]
        )
    };
    let first = member("first-fx-receipt", &targets[0], "40.00", "60.00");
    let second = member("second-fx-receipt", &targets[1], "100.00", "150.00");
    let group_intent = |key: &str, later_target: &str, later_cash: &str| {
        if reviewed_group {
            return format!(
                r#"{{"effective_date":"2026-03-20","idempotency_key":"{key}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"60.00 USD","memo":"first wire"}},{{"side":"credit","account":"1200","amount":"40.00 EUR"}},{{"side":"debit","account":"1000","amount":"{later_cash} USD","memo":"second wire"}},{{"side":"credit","account":"1200","amount":"100.00 EUR"}}],"payments":[{{"payment_leg":1,"targets":[{{"entry":"{}","ordinal":0}},{{"entry":"{}","ordinal":0}}]}},{{"payment_leg":3,"targets":[{{"entry":"{later_target}","ordinal":0}}]}}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{}"],"conversion_account":"2990","realized_fx_account":"4900"}}}}"#,
                targets[0], targets[2], rates[1]
            );
        }
        format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"{key}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"60.00 USD","memo":"first wire"}},{{"side":"credit","account":"1200","amount":"40.00 EUR","settles":[{{"entry":"{}","ordinal":0,"amount":"40.00 EUR"}}]}},{{"side":"debit","account":"1000","amount":"{later_cash} USD","memo":"second wire"}},{{"side":"credit","account":"1200","amount":"100.00 EUR","settles":[{{"entry":"{later_target}","ordinal":0,"amount":"100.00 EUR"}}]}}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{}"],"conversion_account":"2990","realized_fx_account":"4900"}}}}"#,
            targets[0], rates[1]
        )
    };
    let verb = if reviewed_group {
        "settle"
    } else if group {
        "post"
    } else {
        "batch"
    };
    let batch = write(
        &dir,
        "batch.json",
        &if group {
            group_intent("single-entry-fx-group", &targets[1], "150.00")
        } else {
            format!(r#"{{"idempotency_key":"atomic-fx","intents":[{first},{second}]}}"#)
        },
    );
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let post_only = dir.join("post-only-review.token").display().to_string();
    if reviewed_group {
        ok(&[
            "capability",
            "issue",
            "--holder",
            "limited-review",
            "--profile",
            "human",
            "--op",
            "post",
            "--out",
            &post_only,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
        ]);
    }
    let mut before = book_head(&open());
    let plan_path = dir.join("batch.plan").display().to_string();
    let review_path = dir.join("fx-group.review").display().to_string();
    let mut review_digest = String::new();
    let mut approval_vid = String::new();
    let mut sealed_review = None;
    let planned = if reviewed_group {
        let (code, out, err) = fa(
            Some(&book),
            &[
                "settle",
                "--intent",
                &batch,
                "--review-out",
                &review_path,
                "--token",
                &post_only,
                "--json",
            ],
        );
        assert_eq!(code, 7, "{out}\n{err}");
        assert!(!Path::new(&review_path).exists());
        assert_eq!(book_head(&open()), before);
        let reviewed = doc(&ok(&[
            "settle",
            "--intent",
            &batch,
            "--review-out",
            &review_path,
            "--grant",
            "read",
            "--grant",
            "post",
        ]));
        assert_eq!(text(&reviewed, "kind"), "group");
        assert_eq!(book_head(&open()), before);
        review_digest = text(&reviewed, "review_digest").to_string();
        let review = fa::SettlementGroupReview::decode(&std::fs::read(&review_path)?).unwrap();
        assert_eq!(review.known_at(), before);
        assert_eq!(review.allocations().len(), 2);
        let first_allocation = &review.allocations()[0];
        assert_eq!(first_allocation.allocation.request.targets.len(), 2);
        assert_eq!(first_allocation.allocation.allocations.len(), 1);
        assert!(
            first_allocation
                .allocation
                .request
                .targets
                .iter()
                .any(|(vid, ordinal)| { format!("{:032x}", vid.0) == targets[2] && *ordinal == 0 })
        );
        // A reviewer with no Post grant approves the complete expanded effects.
        let controller_key = signing_key(&book, "controller");
        before = book_head(&open());
        let approved = doc(&ok(&[
            "settle",
            "approve",
            "--review",
            &review_path,
            "--digest",
            &review_digest,
            "--as",
            "controller",
            "--sign-key",
            &controller_key,
            "--grant",
            "read",
            "--grant",
            "approve",
        ]));
        approval_vid = text(&approved, "approval_vid").to_string();
        assert_eq!(book_head(&open()).0, before.0 + 1);
        before = book_head(&open());
        sealed_review = Some(review);
        doc(&ok(&[
            "settle",
            "--review",
            &review_path,
            "--digest",
            &review_digest,
            "--approval",
            &approval_vid,
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--grant",
            "read",
            "--grant",
            "post",
        ]))
    } else {
        doc(&ok(&[
            verb,
            "--intent",
            &batch,
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--grant",
            "read",
            "--grant",
            "post",
        ]))
    };
    if let Some(review) = &sealed_review {
        let plan = fa::PostPlan::decode(&std::fs::read(&plan_path)?).unwrap();
        assert_eq!(plan.intent().proposal(), review.proposal());
        assert_eq!(plan.approvals().len(), 1);
        assert_eq!(
            plan.approvals()[0].approved_digest,
            review.proposal().proposal_digest().unwrap()
        );
    }
    if !group {
        assert_eq!(arr(&planned, "members").len(), 2);
    }
    assert_eq!(int(&planned, "snapshot_seq"), Some(i128::from(before.0)));
    assert_eq!(book_head(&open()), before);

    // Both faults leave the saved good plan's source prefix untouched.
    for (name, member_key, later_target, later_cash) in [
        ("wrong-cash", "bad-cash", &targets[1], "149.99"),
        ("overlap", "overlapping", &targets[0], "150.00"),
    ] {
        let path = write(
            &dir,
            &format!("{name}.json"),
            &if group {
                group_intent(name, later_target, later_cash)
            } else {
                let later = member(member_key, later_target, "100.00", later_cash);
                format!(r#"{{"idempotency_key":"{name}","intents":[{first},{later}]}}"#)
            },
        );
        let review_bytes = reviewed_group.then(|| std::fs::read(&review_path).unwrap());
        let mut args = vec![verb, "--intent", &path, "--json"];
        if reviewed_group {
            args.extend(["--review-out", &review_path]);
        }
        let (code, out, err) = fa(Some(&book), &args);
        if reviewed_group && name == "overlap" {
            assert_eq!(code, 2, "{name}: {out}\n{err}");
            assert_eq!(field(&out, "code"), Some("FA-REF-100"));
        } else {
            assert_eq!(code, 3, "{name}: {out}\n{err}");
            assert_eq!(field(&out, "code"), Some("FA-REF-071"));
        }
        if let Some(bytes) = review_bytes {
            assert_eq!(std::fs::read(&review_path)?, bytes);
        }
        assert_eq!(book_head(&open()), before);
    }
    if reviewed_group {
        // An unused target is still validated; a retained revenue leg cannot
        // replace the unused receivable merely because allocation stops early.
        let bad = group_intent("bad-unused-target", &targets[1], "150.00").replace(
            &format!(r#""entry":"{}","ordinal":0"#, targets[2]),
            &format!(r#""entry":"{}","ordinal":1"#, targets[2]),
        );
        let path = write(&dir, "bad-unused-target.json", &bad);
        let original = std::fs::read(&review_path)?;
        let (code, out, err) = fa(
            Some(&book),
            &[
                "settle",
                "--intent",
                &path,
                "--review-out",
                &review_path,
                "--json",
            ],
        );
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(field(&out, "code"), Some("FA-REF-100"));
        assert_eq!(std::fs::read(&review_path)?, original);
        assert_eq!(book_head(&open()), before);
    }
    let committed = doc(&ok(&[
        "commit", "--plan", &plan_path, "--grant", "read", "--grant", "post",
    ]));
    assert_eq!(committed.get("already_recorded"), Some(&Json::Bool(false)));
    let after = book_head(&open());
    assert_eq!(after.0, before.0 + 1);
    assert_eq!(int(&committed, "recorded_at"), Some(i128::from(after.0)));
    {
        let mut observed = open();
        let fold = observed
            .functional_period_activity(
                &fa_policy::Capability::embedded(fa_model::principal_vid("owner"), &["read"])
                    .unwrap(),
                "FY2026-P03",
                None,
            )
            .unwrap()
            .unwrap();
        let account = |code| fa_model::account_vid(observed.context().book_id, code);
        let cell = |code| {
            fold.cells
                .iter()
                .find(|cell| cell.key.account == account(code))
                .unwrap()
        };
        // Plan §5.2: the conversion account takes the cash (210.00) and gives
        // up the relief (168.00) and the realized gain (42.00).
        assert_eq!(
            (cell("2990").debits, cell("2990").credits),
            (21_000, 21_000)
        );
        assert_eq!(cell("1000").net(), Some(21_000));
        assert_eq!(
            cell("1200").net(),
            Some(if reviewed_group { 19_200 } else { 7_200 })
        );
        assert_eq!(cell("4900").net(), Some(-4_200));
    }
    let retry = doc(&ok(&[
        "commit", "--plan", &plan_path, "--grant", "read", "--grant", "post",
    ]));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(int(&retry, "recorded_at"), Some(i128::from(after.0)));
    let direct_out = if reviewed_group {
        let (code, out, err) = fa(
            Some(&book),
            &[
                "settle",
                "--review",
                &review_path,
                "--digest",
                &review_digest,
                "--approval",
                &approval_vid,
                "--grant",
                "read",
                "--grant",
                "post",
                "--json",
            ],
        );
        // Posting the same approved review again names the recorded entry.
        assert_eq!(code, 0, "{out}\n{err}");
        assert_eq!(field(&out, "event"), Some("recorded"));
        let repeated = doc(&out);
        assert_eq!(text(&repeated, "vid"), text(&committed, "vid"));
        assert_eq!(
            text(&repeated, "entry_digest"),
            text(&committed, "entry_digest")
        );
        assert_eq!(int(&repeated, "recorded_at"), Some(i128::from(after.0)));
        assert_eq!(book_head(&open()), after);
        let (code, out, err) = fa(
            Some(&book),
            &[
                "settle",
                "approve",
                "--review",
                &review_path,
                "--digest",
                &review_digest,
                "--as",
                "controller",
                "--sign-key",
                &signing_key(&book, "controller"),
                "--grant",
                "read",
                "--grant",
                "approve",
                "--json",
            ],
        );
        assert_eq!(code, 6, "{out}\n{err}");
        assert_eq!(field(&out, "code"), Some("FA-REF-034"));
        assert_eq!(book_head(&open()), after);
        String::new()
    } else {
        ok(&[
            verb, "--intent", &batch, "--grant", "read", "--grant", "post",
        ])
    };
    let direct = if reviewed_group {
        committed.clone()
    } else {
        doc(&direct_out)
    };
    if group && !reviewed_group {
        assert_eq!(field(&direct_out, "event"), Some("recorded"));
        assert_eq!(text(&direct, "vid"), text(&committed, "vid"));
        assert_eq!(
            text(&direct, "entry_digest"),
            text(&committed, "entry_digest")
        );
        assert_eq!(int(&direct, "recorded_at"), Some(i128::from(after.0)));
    } else if !reviewed_group {
        assert_eq!(direct.get("already_recorded"), Some(&Json::Bool(true)));
    }
    ok(&["verify", "fx-conversion"]);
    ok(&["verify", "open-items"]);
    ok(&["tb", "--functional", "--period", "FY2026-P03"]);
    assert_eq!(book_head(&open()), after);
    if group {
        let entry = text(&direct, "vid");
        let reversed = doc(&ok(&["reverse", entry, "--reason", "WrongAccount"]));
        assert_eq!(int(&reversed, "recorded_at"), Some(i128::from(after.0 + 1)));
        let mut observed = open();
        let cap =
            fa_policy::Capability::embedded(fa_model::principal_vid("owner"), &["read"]).unwrap();
        let fold = observed
            .functional_period_activity(&cap, "FY2026-P03", None)
            .unwrap()
            .unwrap();
        for (code, net) in [
            ("1000", 0),
            ("1200", if reviewed_group { 36_000 } else { 24_000 }),
            ("4900", 0),
            ("2990", 0),
        ] {
            let account = fa_model::account_vid(observed.context().book_id, code);
            assert_eq!(
                fold.cells
                    .iter()
                    .find(|cell| cell.key.account == account)
                    .unwrap()
                    .net(),
                Some(net)
            );
        }
        drop(observed);
        ok(&["verify", "fx-conversion"]);
        ok(&["verify", "open-items"]);
        assert_eq!(book_head(&open()).0, after.0 + 1);
    }
    Ok(())
}

#[test]
fn an_atomic_batch_plan_rehearses_in_order_and_commits_its_saved_bytes_once() -> std::io::Result<()>
{
    use fa::{Book, BookKeys, Entropy};

    let dir = tmp("batch-plan")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Batch Plan Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let open = || Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
    let actor = "batch-planner";
    let invoice_vid = fa_model::entry_vid(
        open().context().book_id,
        &fa_model::principal_vid(actor).0.to_le_bytes(),
        b"invoice-in-batch",
    );
    let invoice_hex = format!("{:032x}", invoice_vid.0);
    let invoice = format!(
        r#"{{"effective_date":"2026-03-15","idempotency_key":"invoice-in-batch","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1200","amount":"50.00 USD"}},{{"side":"credit","account":"4000","amount":"50.00 USD"}}]}}"#
    );
    let receipt = format!(
        r#"{{"effective_date":"2026-03-16","idempotency_key":"receipt-in-batch","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"20.00 USD"}},{{"side":"credit","account":"1200","amount":"20.00 USD","settles":[{{"entry":"{invoice_hex}","ordinal":0,"amount":"20.00 USD"}}]}}]}}"#
    );
    let intent = write(
        &dir,
        "invoice-and-receipt.json",
        &format!(r#"{{"idempotency_key":"invoice-and-receipt","intents":[{invoice},{receipt}]}}"#),
    );
    let plan_path = dir.join("invoice-and-receipt.plan").display().to_string();
    let before = book_head(&open());
    let before_balance = doc(&ok(&["tb", "--period", "FY2026-P03", "--json"]));
    let planned = ok(&[
        "post",
        "--intent",
        &intent,
        "--as",
        actor,
        "--dry-run",
        "--plan-out",
        &plan_path,
        "--json",
    ]);
    assert_eq!(planned.lines().count(), 1, "{planned}");
    assert_eq!(field(&planned, "event"), Some("batch_plan"));
    let plan_data = doc(&planned);
    assert_eq!(int(&plan_data, "snapshot_seq"), Some(i128::from(before.0)));
    assert_eq!(text(&plan_data, "intent_kind"), "PostBatch");
    assert_eq!(text(&plan_data, "scope"), "same-snapshot-batch");
    let members = arr(&plan_data, "members");
    assert_eq!(members.len(), 2, "{planned}");
    assert_eq!(text(&members[0], "vid"), invoice_hex);
    let applied = &arr(&arr(&members[1], "legs")[1], "settles")[0];
    assert_eq!(text(applied, "entry"), invoice_hex);
    assert_eq!(
        text(applied, "entry_digest"),
        text(&members[0], "entry_digest")
    );
    assert_eq!(text(applied, "amount"), "20.00 USD");
    let bytes = std::fs::read(&plan_path)?;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(text(&plan_data, "bytes"), hex);
    let restored = fa::BatchPlan::decode(&bytes).unwrap();
    assert_eq!(restored.prepared_entries().len(), 2);
    assert_eq!(restored.certificate().snapshot_seq, before);
    assert_eq!(
        restored.prepared_entries()[1].proposal.legs[1].settles[0]
            .target
            .vid,
        invoice_vid
    );
    assert_eq!(book_head(&open()), before, "planning never publishes");
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert!(
        open()
            .read_entry(&read_cap, invoice_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        doc(&ok(&["tb", "--period", "FY2026-P03", "--json"])).get("rows"),
        before_balance.get("rows"),
        "neither preview member contributes to the journal"
    );

    // Fail only after the invoice has been staged. No successful plan or
    // output file can escape, and the saved good plan's basis stays valid.
    let unbalanced = format!(
        r#"{{"effective_date":"2026-03-16","idempotency_key":"bad-later-member","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"1.00 USD"}},{{"side":"credit","account":"4000","amount":"0.99 USD"}}]}}"#
    );
    let refused = write(
        &dir,
        "refused-batch.json",
        &format!(r#"{{"idempotency_key":"refused-batch","intents":[{invoice},{unbalanced}]}}"#),
    );
    let refused_plan = dir.join("must-not-exist.plan").display().to_string();
    let (code, failed, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &refused,
            "--as",
            actor,
            "--dry-run",
            "--plan-out",
            &refused_plan,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{failed}\n{err}");
    assert_eq!(failed.lines().count(), 1, "{failed}");
    assert_eq!(field(&failed, "event"), Some("error"));
    assert!(
        text(&doc(&failed), "message").contains("batch member 1"),
        "{failed}"
    );
    assert!(!Path::new(&refused_plan).exists());
    assert_eq!(book_head(&open()), before);
    assert!(
        open()
            .read_entry(&read_cap, invoice_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );

    // Commit the stdout hex transport in a fresh process, then retry the
    // canonical binary artifact. Both must name the same atomic outcome.
    let hex_path = write(&dir, "invoice-and-receipt.hex", &hex);
    let committed = ok(&["commit", "--plan", &hex_path, "--as", actor, "--json"]);
    assert_eq!(field(&committed, "event"), Some("batch_plan_committed"));
    let committed_data = doc(&committed);
    assert_eq!(
        committed_data.get("already_recorded"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        int(&committed_data, "recorded_at"),
        Some(i128::from(before.0 + 1))
    );
    assert_eq!(
        text(&committed_data, "plan_digest"),
        text(&plan_data, "plan_digest")
    );
    assert_eq!(
        text(&committed_data, "certificate_digest"),
        text(&plan_data, "certificate_digest")
    );
    let committed_members = arr(&committed_data, "members");
    assert_eq!(committed_members.len(), members.len());
    for (committed, preview) in committed_members.iter().zip(members) {
        assert_eq!(text(committed, "vid"), text(preview, "vid"));
        assert_eq!(
            text(committed, "entry_digest"),
            text(preview, "entry_digest")
        );
        assert_eq!(text(committed, "period"), "FY2026-P03");
    }
    let posted_head = book_head(&open());
    assert_eq!(posted_head.0, before.0 + 1, "all effects share one commit");
    let open_items = doc(&ok(&["open-items", "--account", "1200", "--json"]));
    let invoice_item = arr(&open_items, "items")
        .iter()
        .find(|item| text(item, "entry") == invoice_hex)
        .expect("the batch invoice remains partly unpaid");
    assert_eq!(text(invoice_item, "original"), "50.00 USD");
    assert_eq!(text(invoice_item, "applied"), "20.00 USD");
    assert_eq!(text(invoice_item, "open"), "30.00 USD");
    let retry = ok(&["commit", "--plan", &plan_path, "--as", actor, "--json"]);
    let retry_data = doc(&retry);
    assert_eq!(retry_data.get("already_recorded"), Some(&Json::Bool(true)));
    for key in [
        "outcome",
        "recorded_at",
        "members",
        "plan_digest",
        "certificate_digest",
    ] {
        assert_eq!(
            retry_data.get(key),
            committed_data.get(key),
            "{key}: {retry}"
        );
    }
    assert_eq!(book_head(&open()), posted_head, "retry never republishes");
    Ok(())
}

/// fa-ih4: posting ahead of the book's fiscal years is a safety refusal
/// (FA-REF-021, exit 7) naming the command that creates the year, never a
/// "corrupt row" foundation failure; following the fix admits the post.
#[test]
fn posting_into_an_uncreated_fiscal_year_names_the_period_create_command() -> std::io::Result<()> {
    let dir = tmp("uncreated-year")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Ahead Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let evidence = source_doc(&dir, &book);
    let ahead = write(
        &dir,
        "ahead.json",
        r#"{"effective_date":"2028-02-10","idempotency_key":"ahead","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"5.00 USD"}]}"#,
    );
    let post = [
        "post",
        "--intent",
        &ahead,
        "--evidence",
        &evidence,
        "--json",
    ];
    let (code, out, err) = fa(Some(&book), &post);
    assert_eq!(code, 7, "{out}\n{err}");
    assert!(
        out.contains("\"event\":\"error\"")
            && out.contains("\"refusal_id\":\"FA-REF-021\"")
            && out.contains("fa period create --fiscal-year 2028, then fa period open FY2028-P02")
            && out.contains(r#""alternatives":["fa period open FY2028-P02"]"#),
        "{out}"
    );
    assert!(!out.contains("corrupt"), "{out}");
    ok(&["period", "create", "--fiscal-year", "2028", "--json"]);
    ok(&["period", "open", "FY2028-P02", "--json"]);
    let posted = ok(&post);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");
    Ok(())
}

#[test]
fn retained_trial_balances_replay_exactly_and_report_later_relevant_entries() -> std::io::Result<()>
{
    use std::io::Write;
    use std::process::Stdio;

    let dir = tmp("report-certificate")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    ok(&["book", "create", "--name", "Certificate Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &rent, "--evidence", &evidence, "--json"]);
    let before = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let known_at = int(&doc(&before), "known_at").unwrap().to_string();
    let mut retained = Vec::new();

    for (name, selector) in [
        ("stock", vec!["--period", "FY2026-P03"]),
        ("asof", vec!["--as-of", "2026-03-15"]),
        ("activity", vec!["--period", "FY2026-P03", "--activity"]),
    ] {
        let path = dir.join(format!("{name}.cert")).display().to_string();
        let mut args = vec!["tb"];
        args.extend(selector);
        args.extend([
            "--as-known-at",
            known_at.as_str(),
            "--certificate-out",
            path.as_str(),
            "--json",
        ]);
        let certified = ok(&args);
        let lines: Vec<&str> = certified.lines().collect();
        assert_eq!(lines.len(), 2, "report and its retained certificate");
        assert_eq!(field(lines[0], "event"), Some("trial_balance"));
        assert_eq!(field(lines[1], "event"), Some("report_certificate"));
        let original = format!("{}\n", lines[0]);
        let certificate = doc(lines[1]);
        let oid = text(&certificate, "oid");
        assert_eq!(oid.len(), 64);
        assert_eq!(field(lines[0], "certificate"), Some(oid));
        assert_eq!(field(lines[1], "certificate"), Some(oid));
        assert_eq!(text(&certificate, "file"), path);
        assert_eq!(text(&certificate, "replay_scope"), "fa-fold-over-prefix");
        assert_eq!(text(&certificate, "authority"), "embedded-owner");
        assert_eq!(text(&certificate, "output_format"), "fa:trial-balance:v1");
        assert!(int(&certificate, "recorded_at") > int(&certificate, "known_at"));
        assert!(text(&certificate, "replay_command").contains(&format!("C:{oid}")));
        assert!(int(&certificate, "native_inputs").is_some_and(|n| n > 0));
        let bytes = std::fs::read(&path)?;
        let decoded = fa::ReportCertificate::decode(&bytes).expect("retained canonical bytes");
        assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
        let replayed = ok(&["replay", &path, "--json"]);
        assert_eq!(replayed, original, "{name}: complete robot line replays");
        assert_eq!(ok(&["replay", oid, "--json"]), original);
        assert_eq!(ok(&["replay", &format!("C:{oid}"), "--json"]), original);
        // fa-waow: the plan's `fa verify certificate` is that replay.
        assert_eq!(ok(&["verify", "certificate", &path, "--json"]), original);
        let status = ok(&["certificate", "status", &path, "--json"]);
        let status = doc(&status);
        assert_eq!(text(&status, "status"), "Current");
        assert_eq!(int(&status, "known_at"), int(&certificate, "known_at"));
        assert_eq!(int(&status, "checked_at"), int(&certificate, "recorded_at"));
        assert!(arr(&status, "later_entries").is_empty());
        assert_eq!(
            doc(&ok(&[
                "certificate",
                "status",
                &format!("C:{oid}"),
                "--json"
            ])),
            status,
        );

        if name == "stock" {
            // Human-copyable hex and actual process stdin use the same decoder
            // as a saved binary certificate, independently of digest lookup.
            let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
                .arg("--book")
                .arg(&book)
                .args(["replay", "-", "--json"])
                .env_remove("FA_BOOK")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            child
                .stdin
                .take()
                .expect("piped stdin")
                .write_all(text(&certificate, "bytes").as_bytes())?;
            let output = child.wait_with_output()?;
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(output.status.success(), "{stdout}");
            check_robot_output(&["replay", "-", "--json"], 0, &stdout);
            assert_eq!(
                stdout, original,
                "hex stdin replays the complete robot line"
            );

            // An explicit output never truncates an existing certificate, and
            // its refusal does not emit a report that looks successfully retained.
            let (code, out, _) = fa(Some(&book), &args);
            assert_eq!(code, 2, "{out}");
            assert_eq!(out.lines().count(), 1, "{out}");
            assert!(out.contains("never overwritten"), "{out}");
            assert_eq!(std::fs::read(&path)?, bytes);

            let frontier = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
            let repeated = ok(&[
                "tb",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                known_at.as_str(),
                "--certify",
                "--json",
            ]);
            let repeated = doc(repeated.lines().nth(1).unwrap());
            assert_eq!(text(&repeated, "oid"), oid);
            assert_eq!(
                int(&repeated, "recorded_at"),
                int(&certificate, "recorded_at")
            );
            assert_eq!(
                report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
                frontier,
                "retaining identical bytes reuses the stored object without publishing",
            );

            for missing in ["C:abcd".to_string(), format!("C:{}", "f".repeat(64))] {
                let (code, out, _) = fa(Some(&book), &["replay", &missing, "--json"]);
                assert_eq!(code, 8, "{out}");
                assert!(out.contains("FA-REF-150"), "{out}");
            }

            let mut damaged = bytes.clone();
            *damaged.last_mut().unwrap() ^= 1;
            let tampered = dir.join("tampered.cert");
            std::fs::write(&tampered, damaged)?;
            for verb in [vec!["replay"], vec!["certificate", "status"]] {
                let tampered = tampered.display().to_string();
                let mut args = verb;
                args.extend([tampered.as_str(), "--json"]);
                let (code, out, _) = fa(Some(&book), &args);
                assert_eq!(code, 8, "{out}");
                assert_eq!(out.lines().count(), 1, "{out}");
                assert!(out.contains("FA-REF-150"), "{out}");
                assert_eq!(field(&out, "certificate"), Some("null"), "{out}");
            }

            let other = dir.join("other-book");
            let (code, out, _) = fa(
                Some(&other),
                &["book", "create", "--name", "Other", "--json"],
            );
            assert_eq!(code, 0, "{out}");
            // The identity refusal precedes any prefix check: this book's head
            // is lower than the certificate's prefix.
            for verb in [vec!["replay"], vec!["certificate", "status"]] {
                let mut args = verb;
                args.extend([path.as_str(), "--json"]);
                let (code, out, _) = fa(Some(&other), &args);
                assert_eq!(code, 8, "{out}");
                assert!(out.contains("another book"), "{out}");
                assert!(out.contains("FA-REF-150"), "{out}");
            }
        }
        retained.push((oid.to_string(), original));
    }
    assert_eq!(
        without_served(&report(
            &book,
            &[
                "tb",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                known_at.as_str(),
                "--json",
            ]
        )),
        without_served(&before),
        "certificate metadata never changes the certified accounting fold"
    );

    let later = write(
        &dir,
        "later.json",
        r#"{"effective_date":"2026-03-14","idempotency_key":"later","legs":[{"side":"debit","account":"6000","amount":"25.00 USD"},{"side":"credit","account":"1000","amount":"25.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &later,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let later_vid = field(&posted, "vid").unwrap();
    for (oid, original) in retained {
        let status = doc(&ok(&["certificate", "status", &oid, "--json"]));
        assert_eq!(text(&status, "status"), "SupersededBy");
        assert_eq!(
            arr(&status, "later_entries"),
            &[Json::Str(later_vid.to_string())]
        );
        assert!(int(&status, "checked_at") > int(&status, "known_at"));
        assert_eq!(ok(&["replay", &oid, "--json"]), original);
    }
    assert_cash_credits(
        &report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        "125.00 USD",
    );
    Ok(())
}

#[test]
fn certified_explanations_and_open_items_replay_before_settlements_and_reversals()
-> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let dir = tmp("certified-report-families")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    ok(&["book", "create", "--name", "Historical Reports", "--json"]);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let head = || book_head(&Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap());
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let before_chart = head().0.to_string();
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    let evidence = source_doc(&dir, &book);
    let invoice = write(
        &dir,
        "invoice.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"certified-invoice","legs":[{"side":"debit","account":"1200","amount":"500.00 USD"},{"side":"credit","account":"4000","amount":"500.00 USD"}]}"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &invoice,
        "--evidence",
        &evidence,
        "--json",
    ]));
    let invoice_vid = text(&posted, "vid").to_string();
    let known_at = int(&posted, "recorded_at").unwrap().to_string();
    let mut retained = Vec::new();

    for (name, command, event, output_format) in [
        (
            "explanation",
            vec!["explain", "balance", "1200", "--period", "FY2026-P03"],
            "balance_explained",
            "fa:balance-explanation:v1",
        ),
        (
            "receivable-items",
            vec!["open-items", "--account", "1200"],
            "open_items",
            "fa:open-items:v1",
        ),
        (
            "all-items",
            vec!["open-items"],
            "open_items",
            "fa:open-items:v1",
        ),
        (
            "empty-cash",
            vec!["open-items", "--account", "1000"],
            "open_items",
            "fa:open-items:v1",
        ),
    ] {
        let mut args = command.clone();
        args.extend(["--as-known-at", known_at.as_str(), "--json"]);
        let frontier = head();
        let plain = ok(&args);
        assert_eq!(head(), frontier, "{name}: ordinary historical read wrote");
        let path = dir.join(format!("{name}.cert")).display().to_string();
        args.extend(["--certificate-out", path.as_str()]);
        let certified = ok(&args);
        let lines: Vec<&str> = certified.lines().collect();
        assert_eq!(lines.len(), 2, "{certified}");
        assert_eq!(field(lines[0], "event"), Some(event));
        assert_eq!(field(lines[1], "event"), Some("report_certificate"));
        let certificate = doc(lines[1]);
        let oid = text(&certificate, "oid");
        assert_eq!(field(lines[0], "certificate"), Some(oid));
        assert_eq!(field(lines[1], "certificate"), Some(oid));
        assert_eq!(text(&certificate, "output_format"), output_format);
        assert_eq!(int(&certificate, "known_at").unwrap().to_string(), known_at);
        assert_eq!(
            int(&certificate, "recorded_at"),
            Some(i128::from(frontier.0 + 1))
        );
        assert_eq!(head().0, frontier.0 + 1, "only retention publishes");

        let data = doc(lines[0]);
        let mut comparable = data.clone();
        if event == "balance_explained" {
            assert_eq!(text(&data, "certificate"), oid);
            let Json::Obj(fields) = &mut comparable else {
                panic!("explanation data must be an object");
            };
            fields
                .iter_mut()
                .find(|(key, _)| key == "certificate")
                .unwrap()
                .1 = Json::Null;
            assert_eq!(text(&arr(&data, "cells")[0], "debits"), "500.00 USD");
            assert_eq!(arr(&data, "contributions").len(), 1);
            assert_eq!(text(&arr(&data, "contributions")[0], "entry"), invoice_vid);
            assert_eq!(arr(&arr(&data, "contributions")[0], "evidence").len(), 1);
        } else {
            let expected_count = match name {
                "all-items" => 2,
                "empty-cash" => 0,
                _ => 1,
            };
            assert_eq!(int(&data, "count"), Some(expected_count));
            if name == "receivable-items" {
                let item = &arr(&data, "items")[0];
                assert_eq!(text(item, "entry"), invoice_vid);
                assert_eq!(text(item, "open"), "500.00 USD");
                assert!(arr(item, "applications").is_empty());
            }
            if name == "empty-cash" {
                assert_eq!(text(&data, "account"), "1000");
            }
        }
        assert_eq!(
            comparable,
            doc(&plain),
            "{name}: certification changed report data"
        );
        let bytes = std::fs::read(&path)?;
        assert!(bytes.starts_with(b"fa:report-certificate:v3"));
        let decoded = fa::ReportCertificate::decode(&bytes).unwrap();
        assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
        let original = format!("{}\n", lines[0]);
        for input in [path.as_str(), oid, &format!("C:{oid}")] {
            assert_eq!(ok(&["replay", input, "--json"]), original, "{name}");
        }
        let current = doc(&ok(&["certificate", "status", oid, "--json"]));
        assert_eq!(text(&current, "status"), "Current");
        assert!(arr(&current, "later_entries").is_empty());
        let stored_at = head();
        let mut retry = command;
        retry.extend(["--as-known-at", known_at.as_str(), "--certify", "--json"]);
        let retry = ok(&retry);
        assert_eq!(text(&doc(&retry), "oid"), oid);
        assert_eq!(head(), stored_at, "exact retained retry is idempotent");
        retained.push((oid.to_string(), original));
    }

    // Refuse unknown and not-yet-created identities before retaining a result.
    // A known empty account above is deliberately distinct from either case.
    let frontier = head();
    for (account, sequence) in [("9999", known_at.as_str()), ("1200", before_chart.as_str())] {
        for command in [
            vec!["explain", "balance", account, "--period", "FY2026-P03"],
            vec!["open-items", "--account", account],
        ] {
            for certified in [false, true] {
                let mut args = command.clone();
                args.extend(["--as-known-at", sequence, "--json"]);
                if certified {
                    args.push("--certify");
                }
                let (code, out, err) = fa(Some(&book), &args);
                assert_eq!(code, 3, "args={args:?}\n{out}\n{err}");
                assert_eq!(out.lines().count(), 1, "{out}");
                assert_eq!(field(&out, "event"), Some("error"));
                assert_eq!(field(&out, "refusal_id"), Some("FA-REF-004"), "{out}");
                assert_eq!(field(&out, "certificate"), Some("null"));
                assert_eq!(head(), frontier, "refusal cannot retain a certificate");
            }
        }
    }

    let receipt = write(
        &dir,
        "receipt.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"certified-receipt","legs":[{{"side":"debit","account":"1000","amount":"200.00 USD"}},{{"side":"credit","account":"1200","amount":"200.00 USD","settles":[{{"entry":"{invoice_vid}","ordinal":0,"amount":"200.00 USD"}}]}}]}}"#
        ),
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &receipt,
        "--evidence",
        &evidence,
        "--json",
    ]));
    let receipt_vid = text(&posted, "vid").to_string();
    let applied = doc(&ok(&["open-items", "--account", "1200", "--json"]));
    let invoice_item = arr(&applied, "items")
        .iter()
        .find(|item| text(item, "entry") == invoice_vid)
        .unwrap();
    assert_eq!(text(invoice_item, "open"), "300.00 USD");
    assert_eq!(
        arr(invoice_item, "applications")[0].get("live"),
        Some(&Json::Bool(true))
    );
    let reversed = doc(&ok(&[
        "reverse",
        &receipt_vid,
        "--reason",
        "WrongAmount",
        "--json",
    ]));
    let reversal_vid = text(&reversed, "vid").to_string();
    let reopened = doc(&ok(&["open-items", "--account", "1200", "--json"]));
    let invoice_item = arr(&reopened, "items")
        .iter()
        .find(|item| text(item, "entry") == invoice_vid)
        .unwrap();
    assert_eq!(text(invoice_item, "open"), "500.00 USD");
    assert_eq!(
        arr(invoice_item, "applications")[0].get("live"),
        Some(&Json::Bool(false))
    );

    let frontier = head();
    for (oid, original) in retained {
        let status = doc(&ok(&["certificate", "status", &oid, "--json"]));
        assert_eq!(text(&status, "status"), "SupersededBy");
        let later = arr(&status, "later_entries");
        assert_eq!(later.len(), 2, "{status:?}");
        assert!(later.contains(&Json::Str(receipt_vid.clone())));
        assert!(later.contains(&Json::Str(reversal_vid.clone())));
        assert_eq!(ok(&["replay", &oid, "--json"]), original);
    }
    assert_eq!(head(), frontier, "historical replay and status never write");
    Ok(())
}

#[test]
fn bare_fa_prints_triage_and_exits_zero_without_a_tui() {
    let (code, out, err) = fa(None, &[]);
    assert_eq!(code, 0);
    assert!(
        out.contains("fa book create") && out.contains("exit codes"),
        "{out}"
    );
    assert!(err.is_empty(), "stderr must be empty on success: {err}");
    let (code, out, _) = fa(None, &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("verify registers"));
}

#[test]
fn typos_are_usage_errors_with_a_suggestion_and_exit_2_never_1() {
    // A writing command's flag typo is never run (a read's runs corrected
    // with a warning: polish_bar.rs first_try_spellings_matrix).
    let (code, out, err) = fa(None, &["post", "--jsno"]);
    assert_eq!(code, 2);
    assert!(
        out.is_empty(),
        "usage errors go to stderr in human mode: {out}"
    );
    assert!(err.contains("--json"), "{err}");
    let (code, out, _) = fa(None, &["perod", "--json"]);
    assert_eq!(code, 2);
    assert!(
        (out.contains("\"event\":\"error\"") && out.contains("\"class\":\"usage\""))
            && out.contains("fa period"),
        "{out}"
    );
    let (code, _, err) = fa(None, &["tb"]);
    assert_eq!(code, 2);
    assert!(err.contains("--book"));
}

#[test]
fn capabilities_and_robot_docs_are_in_tool() {
    let (code, out, _) = fa(None, &["capabilities", "--json"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("\"event\":\"capabilities\"")
            && out.contains("\"code\":8")
            && !out.contains("\"code\":1,"),
        "{out}"
    );
    // The capability model (fa-llx): the closed op vocabulary, the profiles
    // and what each can never hold, and the embedded binding's trust boundary.
    let caps = doc(&out);
    // The invariant clauses this build enforces (fa-37f, MaroonSquirrel 3229).
    let invariants = caps.get("invariants").expect("invariants section");
    let live: Vec<&str> = arr(invariants, "live")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(live.contains(&"FA-INV-01.per-unit"), "{live:?}");
    assert_eq!(arr(invariants, "gate_g1").len(), 18, "{out}");
    // Every registered procedure with its claim class (fa-vpk): the same
    // set `fa procedure list` reports, and a digit test is statistical.
    let procedures = arr(&caps, "procedures");
    let registered = fa_lantern::catalog::registered().unwrap();
    assert_eq!(procedures.len(), registered.len(), "{out}");
    for (listed, row) in procedures.iter().zip(&registered) {
        assert_eq!(text(listed, "id"), row.id);
        assert_eq!(text(listed, "claim"), row.claim.name(), "{}", row.id);
    }
    let claim_of = |id: &str| {
        procedures
            .iter()
            .find(|row| text(row, "id") == id)
            .map(|row| text(row, "claim").to_string())
    };
    assert_eq!(
        claim_of("jet.round_amounts").as_deref(),
        Some("statistical")
    );
    let model = caps.get("capability").expect("capability section");
    let ops: Vec<&str> = arr(model, "ops").iter().filter_map(Json::as_str).collect();
    assert_eq!(ops.len(), 22, "{ops:?}");
    assert_eq!(&ops[20..], &["partial_view", "maintain"]);
    assert!(ops.contains(&"post_closed") && ops.contains(&"rule_change"));
    let agent = arr(model, "profiles")
        .iter()
        .find(|p| text(p, "name") == "Agent")
        .expect("Agent profile");
    let forbidden: Vec<&str> = arr(agent, "forbidden_ops")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(forbidden.contains(&"approve") && forbidden.contains(&"restate"));
    let binding = model.get("binding").expect("binding");
    assert_eq!(text(binding, "profile"), "Human");
    assert_eq!(text(binding, "posture"), "embedded-owner");
    // fa-r3q: a daemon request carrying an issued token is bound to it.
    assert!(text(binding, "trust_boundary").contains("issued token"));
    assert!(text(binding, "trust_boundary").contains("does not authenticate the operator"));
    assert_eq!(text(model, "policy_oid").len(), 64);
    let (code, out, _) = fa(None, &["robot-docs", "exit-codes"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("7 safety") && out.contains("8 verification"),
        "{out}"
    );
    let (code, _, _) = fa(None, &["robot-docs", "guide"]);
    assert_eq!(code, 0);
}

/// R4 (fa-llx): a Lock is dual-controlled, so the CLI plans it, a second
/// principal approves the plan's digest, and the commit cites that approval.
/// Without an approval it refuses 012; with the preparer's own approval, 008.
#[test]
fn a_lock_commits_from_its_plan_with_a_second_principals_approval() -> std::io::Result<()> {
    let dir = tmp("approve-lock")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Approve Co"]).0,
        0
    );
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    let march = "FY2026-P03";
    assert_eq!(fa(Some(&book), &["period", "open", march]).0, 0);
    assert_eq!(
        fa(
            Some(&book),
            &["period", "close", march, "--reason", "Scheduled", "--yes"]
        )
        .0,
        0
    );
    // Confirmed with --yes, so the kernel's verdict is what refuses it.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--reason",
            "Scheduled",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-012\""), "{out}");
    let plan = dir.join("lock.plan").display().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--reason",
            "Scheduled",
            "--plan-out",
            &plan,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"event\":\"period_planned\""), "{out}");
    assert!(out.contains("\"to\":\"Locked\""), "{out}");
    let digest = field(&out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    assert_eq!(digest.len(), 64, "{out}");
    // Planning committed nothing.
    let (_, out, _) = fa(Some(&book), &["period", "list", "--json"]);
    assert!(!out.contains("Locked"), "{out}");
    // An approval needs a plan to bind.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--reason",
            "Scheduled",
            "--approval",
            &"0".repeat(32),
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    // The preparer's own approval is recorded, and refused as self-approval.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--sign-key",
            &signing_key(&book, "operator"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let own = field(&out, "approval_vid").unwrap_or_default().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--plan",
            &plan,
            "--approval",
            &own,
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-008\""), "{out}");
    // A second principal approves; the lock commits citing it.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"event\":\"approved\""), "{out}");
    assert!(out.contains("\"already_recorded\":false"), "{out}");
    let approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"already_recorded\":true"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--plan",
            &plan,
            "--approval",
            &approval,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("\"event\":\"period_transitioned\"") && out.contains("\"to\":\"Locked\""),
        "{out}"
    );
    let locked = field(&out, "control_entry").unwrap_or_default().to_string();
    // Replaying the exact plan with the same approval is the identical
    // request (FA-INV-09, fa-l93 D13): it returns the recorded lock and
    // writes nothing, although the period is Locked now.
    let (_, before, _) = fa(Some(&book), &["book", "info", "--json"]);
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--plan",
            &plan,
            "--approval",
            &approval,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("recorded"), "{out}");
    assert_eq!(field(&out, "vid"), Some(locked.as_str()), "{out}");
    let (_, after, _) = fa(Some(&book), &["book", "info", "--json"]);
    assert_eq!(after, before, "the replay wrote nothing");
    // A different request after the lock is still the illegal transition.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "close",
            march,
            "--reason",
            "Scheduled",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("\"refusal_id\":\"FA-REF-040\""), "{out}");
    Ok(())
}

#[test]
fn a_grant_typo_is_a_usage_error_naming_the_op_never_a_silently_held_string() -> std::io::Result<()>
{
    let dir = tmp("grant-typo")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Grant Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"g-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &ev,
            "--grant",
            "post_clsoed",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        (out.contains("\"event\":\"error\"") && out.contains("\"class\":\"usage\"")),
        "{out}"
    );
    assert!(out.contains("did you mean `post_closed`"), "{out}");
    // Nothing was posted; the corrected grant posts.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &ev,
            "--grant",
            "post_closed",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"event\":\"posted\""), "{out}");
    Ok(())
}

/// fa-40l (rulings 171/173): the Book boundary anchors caller spellings;
/// the robot book remains its hex ID. Exercise the real binary from child
/// working directories without changing this test process's cwd. This is
/// a regression probe, not a claim that the old binary was executed here.
#[test]
fn book_path_aliases_have_byte_identical_robot_read_output() -> std::io::Result<()> {
    let dir = tmp("book-path-aliases")?;
    let caller = dir.join("caller");
    std::fs::create_dir(&caller)?;
    let book = dir.join("acme");
    assert!(book.is_absolute(), "absolute alias: {}", book.display());

    let run = |cwd: &Path, spelling: &Path, via_env: bool, args: &[&str]| -> Vec<u8> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
        cmd.current_dir(cwd).env_remove("FA_BOOK");
        if via_env {
            cmd.env("FA_BOOK", spelling);
        } else {
            cmd.arg("--book").arg(spelling);
        }
        let out = cmd.args(args).output().expect("run fa in child cwd");
        let code = out.status.code().unwrap_or(-1);
        let stdout = std::str::from_utf8(&out.stdout).expect("robot stdout is UTF-8");
        let stderr = String::from_utf8_lossy(&out.stderr);
        check_robot_output(args, code, stdout);
        assert_eq!(
            code, 0,
            "cwd={cwd:?} book={spelling:?} via_env={via_env} args={args:?}\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(stderr.is_empty(), "success stderr: {stderr}");
        out.stdout
    };
    let parent_alias = Path::new("../acme");
    let created = run(
        &caller,
        parent_alias,
        false,
        &["book", "create", "--name", "Path Alias Co", "--json"],
    );
    let created_text = std::str::from_utf8(&created).unwrap();
    assert_eq!(text(&robot_line(created_text), "event"), "book_created");
    let created_data = doc(created_text);
    assert_eq!(text(&created_data, "name"), "Path Alias Co");
    let book_id = text(&created_data, "book_id").to_string();
    assert_eq!(book_id.len(), 32, "book ID: {created_text}");
    assert!(book_id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(text(&robot_line(created_text), "book"), book_id);
    assert!(book.join("book.keys").is_file() && book.join("store").is_dir());

    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Alias Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Alias Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let installed = run(
        &caller,
        parent_alias,
        false,
        &["chart", "import", &chart, "--json"],
    );
    let installed_text = std::str::from_utf8(&installed).unwrap();
    assert_eq!(
        text(&robot_line(installed_text), "event"),
        "chart_installed"
    );
    assert_eq!(int(&doc(installed_text), "accounts"), Some(2));

    for (args, event) in [
        (["book", "info", "--json"], "book"),
        (["chart", "list", "--json"], "accounts"),
    ] {
        let absolute = run(&caller, &book, false, &args);
        let stdout = std::str::from_utf8(&absolute).unwrap();
        let envelope = robot_line(stdout);
        assert_eq!(text(&envelope, "event"), event, "{stdout}");
        assert_eq!(text(&envelope, "book"), book_id, "{stdout}");
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        assert_eq!(text(coordinate, "branch"), "trunk", "{stdout}");
        assert!(int(coordinate, "known_at").is_some_and(|seq| seq > 0));
        let data = doc(stdout);
        if event == "book" {
            assert_eq!(text(&data, "book_id"), book_id, "{stdout}");
            assert_eq!(int(&data, "accounts"), Some(2), "{stdout}");
        } else {
            let accounts = arr(&data, "accounts");
            let actual: Vec<_> = accounts
                .iter()
                .map(|a| (text(a, "code"), text(a, "name"), text(a, "unit")))
                .collect();
            assert_eq!(
                actual,
                vec![("1000", "Alias Cash", "USD"), ("6000", "Alias Rent", "USD")],
                "{stdout}"
            );
        }
        for (cwd, spelling) in [
            (caller.as_path(), parent_alias),
            (dir.as_path(), Path::new("./acme")),
            (caller.as_path(), book.as_path()),
        ] {
            for via_env in [false, true] {
                let aliased = run(cwd, spelling, via_env, &args);
                assert_eq!(
                    aliased, absolute,
                    "complete stdout differs: cwd={cwd:?} book={spelling:?} via_env={via_env} args={args:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_genesis_workflow_end_to_end_with_the_exit_code_contract() -> std::io::Result<()> {
    let dir = tmp("genesis")?;
    let book = dir.join("book");

    // No book yet: environment error, exit 4.
    let (code, out, _) = fa(Some(&book), &["book", "info", "--json"]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("\"event\":\"error\""));

    let (code, out, err) = fa(
        Some(&book),
        &["book", "create", "--name", "Test Co", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("\"event\":\"book_created\""));
    assert!(book.join("book.keys").exists() && book.join("store").exists());
    let (code, _, err) = fa(Some(&book), &["book", "create", "--name", "Test Co"]);
    assert_ne!(code, 0, "keys are never overwritten: {err}");

    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1","name":"Assets","type":"Asset","leaf":false,"unit":"USD"},{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD","parent":"1"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let (code, out, err) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("\"event\":\"chart_installed\"") && out.contains("\"accounts\":3"));
    let (code, out, _) = fa(Some(&book), &["chart", "list", "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"code\":\"1000\"") && out.contains("\"leaf\":false"));

    let (code, out, err) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, _) = fa(Some(&book), &["period", "list", "--json"]);
    assert_eq!(code, 0);
    assert!(out.contains("\"state\":\"Future\""));
    let march = "FY2026-P03";
    let (code, out, err) = fa(Some(&book), &["period", "open", march, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("\"from\":\"Future\"") && out.contains("\"to\":\"Open\""));
    let ev = source_doc(&dir, &book);

    let intent = write(
        &dir,
        "entry.json",
        r#"{"class":"Original","effective_date":"2026-03-15","description":"March rent","idempotency_key":"inv-1001","legs":[{"side":"debit","account":"6000","amount":"1500.00 USD"},{"side":"credit","account":"1000","amount":"1500.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(
        out.contains("\"event\":\"posted\"") && out.contains(&format!("\"period\":\"{march}\"")),
        "{out}"
    );
    assert!(err.is_empty(), "stderr empty on success: {err}");
    let (code, next, err) = follow_next_action(&book, &out, march);
    assert_eq!(code, 0, "posted's next action: {next}\n{err}");
    let vid = field(&out, "vid").unwrap().to_string();
    let digest = field(&out, "entry_digest").unwrap().to_string();

    // Same intent again: recorded, exit 0, same digest.
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0);
    assert!(out.contains("\"event\":\"recorded\""), "{out}");
    assert_eq!(field(&out, "entry_digest"), Some(digest.as_str()));

    // Read it back by vid.
    let (code, out, _) = fa(Some(&book), &["entry", "show", &vid, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("\"found\":true") && out.contains("\"1500.00 USD\""),
        "{out}"
    );

    // Unbalanced: exit 3, refusal object on stdout, nothing invented.
    let bad = write(
        &dir,
        "bad.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"inv-1002","legs":[{"side":"debit","account":"6000","amount":"1500.00 USD"},{"side":"credit","account":"1000","amount":"1499.99 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &bad, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(
        out.contains("\"event\":\"error\"")
            && out.contains("\"class\":\"refusal\"")
            && out.contains("\"refusal_id\":\"FA-REF-001\"")
            && out.contains("\"fix\":\""),
        "{out}"
    );
    assert!(
        err.contains("FA-REF-001"),
        "diagnostics on stderr too: {err}"
    );

    // A float amount is a usage error, not a rounding.
    let float = write(
        &dir,
        "float.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"inv-1003","legs":[{"side":"debit","account":"6000","amount":1500.5},{"side":"credit","account":"1000","amount":"1500.50 USD"}]}"#,
    );
    let (code, _, err) = fa(
        Some(&book),
        &["post", "--intent", &float, "--evidence", &ev],
    );
    assert_eq!(code, 2);
    assert!(err.contains("amounts as strings"), "{err}");

    // Reopen the persistent book for every command. Stock carries the earlier
    // period's real posting; no invented opening entry is supplied to the report.
    let (code, out, err) = fa(Some(&book), &["period", "open", "FY2026-P02", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let opening = write(
        &dir,
        "february.json",
        r#"{"effective_date":"2026-02-20","idempotency_key":"february-rent","legs":[{"side":"debit","account":"6000","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &opening, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let future = write(
        &dir,
        "future-in-march.json",
        r#"{"effective_date":"2026-03-25","idempotency_key":"future-in-march","legs":[{"side":"debit","account":"6000","amount":"200.00 USD"},{"side":"credit","account":"1000","amount":"200.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &future, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let before_backdate = field(&out, "recorded_at").unwrap().to_string();
    let backdate = write(
        &dir,
        "late-recorded-backdate.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"late-recorded-backdate","legs":[{"side":"debit","account":"6000","amount":"300.00 USD"},{"side":"credit","account":"1000","amount":"300.00 USD"}]}"#,
    );
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &backdate, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let after_backdate = field(&out, "recorded_at").unwrap().to_string();
    assert!(after_backdate.parse::<u64>().unwrap() > before_backdate.parse::<u64>().unwrap());

    let stock = report(&book, &["tb", "--period", march, "--json"]);
    assert!(
        stock.contains("\"pending_unit_totals\":[{\"credits_pending\":\"0.00 USD\",\"debits_pending\":\"0.00 USD\",\"unit\":\"USD\"}]"),
        "{stock}"
    );
    let (code, human, err) = fa(Some(&book), &["tb", "--period", march]);
    assert_eq!(code, 0, "{human}\n{err}");
    assert!(err.is_empty(), "{err}");
    assert!(
        human.contains("posted debits")
            && human.contains("posted credits")
            && human.contains("pending debits")
            && human.contains("pending credits"),
        "{human}"
    );
    assert_cash_credits(&stock, "2100.00 USD"); // 100 opening + 1500 + 200 + 300.
    assert_eq!(field(&stock, "mode"), Some("stock"));
    assert_eq!(field(&stock, "activity"), Some("false"));
    assert_eq!(field(&stock, "effective_through"), Some("2026-03-31"));
    assert_eq!(field(&stock, "known_at"), Some(after_backdate.as_str()));
    let duplicate_stock = report(
        &book,
        &["tb", "--period", march, "--period", march, "--json"],
    );
    assert_eq!(
        duplicate_stock, stock,
        "duplicate selectors must not count twice"
    );

    let old_stock = report(
        &book,
        &[
            "tb",
            "--period",
            march,
            "--as-known-at",
            &before_backdate,
            "--json",
        ],
    );
    assert_cash_credits(&old_stock, "1800.00 USD");
    assert_eq!(
        field(&old_stock, "known_at"),
        Some(before_backdate.as_str())
    );

    let activity = report(&book, &["tb", "--period", march, "--activity", "--json"]);
    assert_cash_credits(&activity, "2000.00 USD"); // The February opening is excluded.
    assert_eq!(field(&activity, "mode"), Some("activity"));
    assert_eq!(field(&activity, "activity"), Some("true"));
    assert_eq!(field(&activity, "effective_through"), Some("null"));
    let duplicate_activity = report(
        &book,
        &[
            "tb",
            "--period",
            march,
            "--period",
            march,
            "--activity",
            "--json",
        ],
    );
    assert_eq!(duplicate_activity, activity);

    let as_of = report(
        &book,
        &[
            "tb",
            "--as-of",
            "2026-03-15",
            "--as-known-at",
            "HEAD",
            "--json",
        ],
    );
    assert_cash_credits(&as_of, "1900.00 USD"); // Excludes the March 25 entry.
    assert_eq!(field(&as_of, "effective_through"), Some("2026-03-15"));
    assert_eq!(field(&as_of, "known_at"), Some(after_backdate.as_str()));
    let earlier = report(
        &book,
        &[
            "tb",
            "--as-of",
            "2026-03-15",
            "--as-known-at",
            &before_backdate,
            "--json",
        ],
    );
    assert_cash_credits(&earlier, "1600.00 USD"); // Also excludes the late recorded March 10 entry.
    assert_eq!(field(&earlier, "known_at"), Some(before_backdate.as_str()));
    let before_march = report(&book, &["tb", "--as-of", "2026-03-09", "--json"]);
    assert_cash_credits(&before_march, "100.00 USD");
    let old_activity = report(
        &book,
        &[
            "tb",
            "--period",
            march,
            "--activity",
            "--as-known-at",
            &before_backdate,
            "--json",
        ],
    );
    assert_cash_credits(&old_activity, "1700.00 USD");
    let fiscal_stock = report(&book, &["tb", "--fiscal-year", "2026", "--json"]);
    assert_cash_credits(&fiscal_stock, "2100.00 USD");
    assert_eq!(
        field(&fiscal_stock, "effective_through"),
        Some("2026-12-31")
    );
    let fiscal_activity = report(
        &book,
        &["tb", "--fiscal-year", "2026", "--activity", "--json"],
    );
    assert_cash_credits(&fiscal_activity, "2100.00 USD");

    // Every unsupported or ambiguous selector is a usage error, not an empty
    // success, a HEAD fallback or a silently converted instant.
    for args in [
        vec!["tb", "--period", march, "--as-of", "2026-03-15", "--json"],
        vec![
            "tb",
            "--fiscal-year",
            "2026",
            "--as-of",
            "2026-03-15",
            "--json",
        ],
        vec!["tb", "--as-of", "2026-03-15", "--activity", "--json"],
        vec!["tb", "--period", march, "--fiscal-year", "2026", "--json"],
        vec!["tb", "--as-of", "2026-03-15T00:00:00Z", "--json"],
        vec!["tb", "--as-of", "2026-02-30", "--json"],
        vec!["tb", "--period", march, "--as-known-at", "-1", "--json"],
        vec![
            "tb",
            "--period",
            march,
            "--as-known-at",
            "18446744073709551616",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--as-known-at",
            "18446744073709551615",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--as-known-at",
            "HEAD",
            "--as-known-at",
            &before_backdate,
            "--json",
        ],
        vec![
            "tb",
            "--as-of",
            "2026-03-15",
            "--as-of",
            "2026-03-16",
            "--json",
        ],
        vec!["book", "info", "--as-known-at", "HEAD", "--json"],
        vec![
            "verify",
            "registers",
            "--period",
            march,
            "--activity",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "args={args:?}\nstdout={out}\nstderr={err}");
        assert!(
            !err.is_empty(),
            "refusal diagnostics missing: args={args:?}\n{out}"
        );
        assert_ne!(field(&out, "event"), Some("trial_balance"), "{out}");
        if args
            .iter()
            .any(|arg| arg.contains('T') && arg.contains(':'))
        {
            assert!(err.contains("instant selectors are unsupported"), "{err}");
        }
    }
    // A period the book does not have is refused as such, not as usage.
    for args in [
        &["tb", "--period", "UNKNOWN", "--json"][..],
        &["tb", "--period", "UNKNOWN", "--activity", "--json"],
    ] {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 7, "args={args:?}\nstdout={out}\nstderr={err}");
        assert_eq!(field(&out, "event"), Some("error"), "{out}");
        assert!(out.contains("\"code\":\"FA-REF-021\""), "{out}");
    }

    // Registers verify; then a close makes posting a safety block.
    let (code, out, _) = fa(
        Some(&book),
        &["registers", "materialize", "--period", march, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let (code, next, err) = follow_next_action(&book, &out, march);
    assert_eq!(
        code, 0,
        "registers_materialized's next action: {next}\n{err}"
    );
    let (code, out, _) = fa(
        Some(&book),
        &["verify", "registers", "--period", march, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"event\":\"registers_verified\""));
    assert!(out.contains("\"projection_errors\":[]"), "{out}");
    assert!(out.contains("\"pending_drift\":[]"), "{out}");

    let late = write(
        &dir,
        "late.json",
        r#"{"effective_date":"2026-03-20","idempotency_key":"inv-2001","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, _, _) = fa(Some(&book), &["period", "soft-close", march]);
    assert_eq!(code, 0);
    // A SoftClosed period still takes a post under `post_softclosed`; it lands
    // in March after the register was materialized. The checked prefix stays
    // valid and ordinary lag remains a successful verification.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &late,
            "--evidence",
            &ev,
            "--grant",
            "post_softclosed",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out, err) = fa(
        Some(&book),
        &["verify", "registers", "--period", march, "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("registers_verified"));
    let verified = doc(&out);
    let checks = arr(&verified, "periods");
    assert_eq!(checks[0].get("stale"), Some(&Json::Bool(true)));
    assert!(int(&checks[0], "lag_entries").is_some_and(|n| n >= 1));
    assert!(out.contains("fa registers advance --period FY2026-P03 --json"));
    let (code, _, _) = fa(
        Some(&book),
        &["period", "close", march, "--reason", "Scheduled", "--yes"],
    );
    assert_eq!(code, 0);
    let later = write(
        &dir,
        "later.json",
        r#"{"effective_date":"2026-03-21","idempotency_key":"inv-2002","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &later, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 7, "{out}");
    assert!(
        out.contains("\"refusal_id\":\"FA-REF-010\"") && out.contains("Closed"),
        "{out}"
    );
    // An illegal transition is a safety block too.
    let (code, out, _) = fa(Some(&book), &["period", "open", march, "--json"]);
    assert_eq!(code, 7, "{out}");
    // Reopening a Closed period is case-bound (Appendix C W(reopen, 2, case)):
    // with no restatement case to decide the exclusion it is refused under
    // SoD, never exempted (fa-llx). Confirmed with --yes, so the kernel's
    // verdict, not the confirmation gate, is what refuses it.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "reopen",
            march,
            "--reason",
            "LateTransactions",
            "--to",
            "open",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert!(
        out.contains("\"refusal_id\":\"FA-REF-008\"")
            && out.contains("case_preparer")
            && out.contains("sod_policy.toml#period-reopen-closed")
            && out.contains("fa case approve"),
        "{out}"
    );

    // Human mode on the same book: plain text, no JSON.
    let (code, out, _) = fa(Some(&book), &["book", "info"]);
    assert_eq!(code, 0);
    assert!(
        !out.contains("\"event\"") && out.contains("accounts"),
        "{out}"
    );
    Ok(())
}

/// The actual binary uses the authorized HEAD readers after rehydration;
/// historical and period-restricted reads retain their declared basis.
#[test]
fn authorized_head_reports_disclose_their_basis_and_keep_restricted_fallback_pinned()
-> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};
    use fgdb_types::CommitSeq;

    let dir = tmp("authorized-head-reports")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = vec!["--book", "book"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(&argv)
            .env_remove("FA_BOOK")
            .output()
            .expect("run native fa");
        let code = output.status.code().unwrap_or(-1);
        let out = String::from_utf8(output.stdout).unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        check_robot_output(&argv, code, &out);
        eprintln!("$ fa {} -> {code}\n{out}{err}", argv.join(" "));
        (code, out, err)
    };
    let ok = |args: &[&str]| {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}: {out}{err}");
        assert!(err.is_empty(), "{args:?}: {err}");
        out
    };
    ok(&["book", "create", "--name", "Authorized head reads"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    let period = "FY2026-P03";
    ok(&["period", "open", period]);
    let evidence = source_doc(&dir, &book);
    let mut posted_at = Vec::new();
    let mut cursor = None;
    for (key, amount) in [("first", "10.00 USD"), ("tail", "2.00 USD")] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"{amount}"}},{{"side":"credit","account":"1000","amount":"{amount}"}}]}}"#,
            ),
        );
        let posted = doc(&ok(&["post", "--intent", &intent, "--evidence", &evidence]));
        posted_at.push(int(&posted, "recorded_at").unwrap());
        if key == "first" {
            cursor = int(
                &doc(&ok(&["registers", "advance", "--period", period])),
                "through",
            );
        }
    }
    let cursor = cursor.expect("published maintenance cursor");
    for activity in [false, true] {
        let mut args = vec!["tb", "--period", period];
        if activity {
            args.push("--activity");
        }
        let data = doc(&ok(&args));
        assert_eq!(int(&data, "known_at"), Some(posted_at[1]));
        assert!(data.render().contains("\"debits\":\"12.00 USD\""));
        assert!(data.render().contains("\"credits\":\"12.00 USD\""));
        let served = data.get("served").unwrap();
        assert_eq!(
            served.get("mode").and_then(Json::as_str),
            Some("maintained")
        );
        assert!(int(served, "tail_length").unwrap() > 0);
        let rows = arr(served, "periods");
        assert_eq!(rows.len(), 1);
        assert_eq!(int(&rows[0], "served_at"), Some(cursor));
        assert_eq!(rows[0].get("period").and_then(Json::as_str), Some(period));

        // The advance covered the first entry exactly, so a read of that
        // moment comes from the checkpoint it published.
        assert_eq!(cursor, posted_at[0]);
        let covered = cursor.to_string();
        let mut covered_args = args.clone();
        covered_args.extend(["--as-known-at", &covered]);
        let historical = doc(&ok(&covered_args));
        assert_eq!(int(&historical, "known_at"), Some(cursor));
        let serving = historical.get("served").expect("historical serving basis");
        assert_eq!(
            serving.get("mode").and_then(Json::as_str),
            Some("maintained"),
            "{historical:?}"
        );
        assert_eq!(int(serving, "tail_length"), Some(0));
        assert_eq!(int(&arr(serving, "periods")[0], "served_at"), Some(cursor));
        assert!(historical.render().contains("\"debits\":\"10.00 USD\""));
        assert!(historical.render().contains("\"credits\":\"10.00 USD\""));

        // One commit later no checkpoint covers the snapshot, and this
        // process has not loaded the commits after the last one.
        let later = (cursor + 1).to_string();
        args.extend(["--as-known-at", &later]);
        let historical = doc(&ok(&args));
        assert_eq!(int(&historical, "known_at"), Some(cursor + 1));
        let serving = historical.get("served").expect("historical serving basis");
        assert_eq!(serving.get("mode").and_then(Json::as_str), Some("literal"));
        assert!(
            serving
                .get("reason")
                .and_then(Json::as_str)
                .unwrap()
                .contains("selected snapshot"),
            "{historical:?}"
        );
        assert!(historical.render().contains("\"debits\":\"10.00 USD\""));
        assert!(historical.render().contains("\"credits\":\"10.00 USD\""));
    }
    let as_of = doc(&ok(&["tb", "--as-of", "2026-03-31"]));
    assert_eq!(int(&as_of, "known_at"), Some(posted_at[1]));
    assert!(as_of.render().contains("\"debits\":\"12.00 USD\""));
    assert!(as_of.render().contains("\"credits\":\"12.00 USD\""));
    let serving = as_of.get("served").unwrap();
    assert_eq!(
        serving.get("mode").and_then(Json::as_str),
        Some("maintained")
    );
    assert_eq!(int(serving, "tail_length"), Some(1));
    assert_eq!(int(&arr(serving, "periods")[0], "served_at"), Some(cursor));

    let midperiod = doc(&ok(&["tb", "--as-of", "2026-03-14"]));
    let serving = midperiod.get("served").unwrap();
    assert_eq!(serving.get("mode").and_then(Json::as_str), Some("literal"));
    assert!(
        serving
            .get("reason")
            .and_then(Json::as_str)
            .unwrap()
            .contains("straddles 2026-03-14")
    );
    assert!(arr(&midperiod, "rows").is_empty());

    for (known_at, mode) in [(cursor, "maintained"), (cursor + 1, "literal")] {
        let coordinate = known_at.to_string();
        let historical_as_of = doc(&ok(&[
            "tb",
            "--as-of",
            "2026-03-31",
            "--as-known-at",
            &coordinate,
        ]));
        assert_eq!(int(&historical_as_of, "known_at"), Some(known_at));
        assert_eq!(
            historical_as_of
                .get("served")
                .and_then(|served| served.get("mode"))
                .and_then(Json::as_str),
            Some(mode)
        );
        assert!(
            historical_as_of
                .render()
                .contains("\"debits\":\"10.00 USD\"")
        );
    }

    ok(&[
        "capability",
        "issue",
        "--holder",
        "march-as-of-reader",
        "--profile",
        "agent",
        "--op",
        "read",
        "--effective-through",
        "2026-03-31",
        "--out",
        "march-as-of.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
    ]);
    let scoped = doc(&ok(&[
        "--token",
        "march-as-of.token",
        "tb",
        "--as-of",
        "2026-03-31",
    ]));
    assert_eq!(scoped.get("rows"), as_of.get("rows"));
    assert_eq!(
        scoped
            .get("served")
            .and_then(|served| served.get("mode"))
            .and_then(Json::as_str),
        Some("literal")
    );
    let (code, out, _) = run(&[
        "--token",
        "march-as-of.token",
        "tb",
        "--as-of",
        "2026-04-01",
    ]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-011"), "{out}");

    ok(&[
        "capability",
        "issue",
        "--holder",
        "march-reader",
        "--profile",
        "agent",
        "--op",
        "read",
        "--period",
        period,
        "--out",
        "march.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
    ]);
    let restricted = doc(&ok(&[
        "--token",
        "march.token",
        "tb",
        "--activity",
        "--period",
        period,
    ]));
    let served = restricted.get("served").unwrap();
    assert_eq!(served.get("mode").and_then(Json::as_str), Some("literal"));
    assert!(
        served
            .get("reason")
            .and_then(Json::as_str)
            .unwrap()
            .contains("cannot load the register window")
    );
    assert!(restricted.render().contains("\"debits\":\"12.00 USD\""));
    assert!(restricted.render().contains("\"credits\":\"12.00 USD\""));
    let selected = posted_at[1].to_string();
    let historical = doc(&ok(&[
        "--token",
        "march.token",
        "tb",
        "--activity",
        "--period",
        period,
        "--as-known-at",
        &selected,
    ]));
    assert_eq!(int(&historical, "known_at"), Some(posted_at[1]));
    let served = historical.get("served").unwrap();
    assert_eq!(served.get("mode").and_then(Json::as_str), Some("literal"));
    assert!(
        served
            .get("reason")
            .and_then(Json::as_str)
            .unwrap()
            .contains("`periods` caveat")
    );
    assert!(historical.render().contains("\"debits\":\"12.00 USD\""));
    assert!(historical.render().contains("\"credits\":\"12.00 USD\""));
    for args in [
        vec!["--token", "march.token", "tb", "--period", period],
        vec![
            "--token",
            "march.token",
            "tb",
            "--activity",
            "--period",
            "FY2026-P04",
        ],
    ] {
        let (code, out, _) = run(&args);
        assert_eq!(code, 7, "{out}");
        assert!(out.contains("FA-REF-011"), "{out}");
    }

    // A fresh process can load the tail before compaction. Reopening after
    // the cut starts with a lazy delta window.
    let march_end = ["tb", "--as-of", "2026-03-31"];
    let before_cut = doc(&ok(&march_end));
    let served = before_cut.get("served").unwrap();
    assert_eq!(
        served.get("mode").and_then(Json::as_str),
        Some("maintained")
    );
    assert_eq!(int(&arr(served, "periods")[0], "served_at"), Some(cursor));
    let cursor = CommitSeq(u64::try_from(cursor).unwrap());
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let head = {
        let mut handle = Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
        let head = book_head(&handle);
        assert!(cursor < head);
        handle.compact_storage().unwrap();
        assert_eq!(book_head(&handle), head);
        head
    };
    let reopened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert_eq!(book_head(&reopened), head);
    assert!(
        !reopened
            .has_delta_since(&read_cap, cursor)
            .unwrap()
            .unwrap()
    );
    assert!(reopened.has_delta_since(&read_cap, head).unwrap().unwrap());
    drop(reopened);

    let selected = head.0.to_string();
    let pinned = doc(&ok(&[
        "tb",
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        &selected,
    ]));
    let served = pinned.get("served").unwrap();
    assert_eq!(served.get("mode").and_then(Json::as_str), Some("literal"));
    assert!(
        served
            .get("reason")
            .and_then(Json::as_str)
            .unwrap()
            .contains("delta window")
    );
    // A HEAD request can authenticate and load the retained capsules.
    let rehydrated = doc(&ok(&march_end));
    assert_eq!(rehydrated.get("served"), before_cut.get("served"));
    assert_eq!(int(&pinned, "known_at"), Some(i128::from(head.0)));
    for report in [&pinned, &rehydrated] {
        for field in ["known_at", "effective_through", "rows", "unit_totals"] {
            assert_eq!(report.get(field), before_cut.get(field), "{field}");
        }
    }
    Ok(())
}

/// Exercise the incremental engine through fresh binary invocations and a
/// real persisted book. A full-fold rebuild on every call cannot satisfy
/// the suffix decode count or the no-write retry below.
#[test]
fn register_advance_consumes_only_new_entries_and_refuses_damaged_cache() -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{property, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp("register-advance")?;
    let book = dir.join("book");
    let book_id = Id128([57; 16]);
    let keys = BookKeys::for_development(57);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id,
            name: "Incremental registers".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(57),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let period = "FY2026-P03";
    ok(&["period", "open", period, "--json"]);
    let evidence = source_doc(&dir, &book);
    let first = write(
        &dir,
        "first.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"first","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &first,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let advance = ["registers", "advance", "--period", period, "--json"];
    let initial_output = ok(&advance);
    let initial = doc(&initial_output);
    assert_eq!(initial.get("wrote"), Some(&Json::Bool(true)));
    assert_eq!(initial.get("rebuilt"), Some(&Json::Bool(false)));
    assert_eq!(int(&initial, "entries"), Some(1));
    assert_eq!(int(&initial, "cells"), Some(2));
    assert_eq!(int(&initial, "from"), Some(0));
    assert!(int(&initial, "entries_decoded").unwrap() > 0);
    let first_through = int(&initial, "through").unwrap();
    assert!(int(&initial, "recorded_at").unwrap() > first_through);
    assert_eq!(int(&initial, "checkpoint_through"), Some(first_through));
    assert_eq!(text(&initial, "checkpoint_digest").len(), 64);
    assert_eq!(int(&initial, "checkpoint_cadence"), Some(1));
    assert_eq!(initial.get("recovered_from"), Some(&Json::Null));
    // Follow the emitted next action after filling its documented selector;
    // a hint that omits the required period must fail through the real CLI.
    let envelope = robot_line(&initial_output);
    let actions = arr(&envelope, "next_actions");
    assert_eq!(actions.len(), 1, "{initial_output}");
    assert!(!text(&actions[0], "why").is_empty());
    let command = text(&actions[0], "command").replace("<code>", period);
    let mut words = command.split_whitespace();
    assert_eq!(words.next(), Some("fa"), "{command}");
    let verification = ok(&words.collect::<Vec<_>>());
    assert_eq!(field(&verification, "event"), Some("registers_verified"));

    // A separate valid cache will lag the next post. Mixed verification
    // must not suggest advancing when another selected cache is corrupt.
    ok(&["registers", "advance", "--period", "FY2026-P01", "--json"]);

    let second = write(
        &dir,
        "second.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"second","legs":[{"side":"debit","account":"6000","amount":"20.00 USD"},{"side":"credit","account":"1000","amount":"20.00 USD"}]}"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &second,
        "--evidence",
        &evidence,
        "--json",
    ]));
    let current = doc(&ok(&advance));
    assert_eq!(int(&current, "from"), Some(first_through));
    assert_eq!(int(&current, "through"), int(&posted, "recorded_at"));
    assert_eq!(int(&current, "entries_decoded"), Some(1));
    assert_eq!(int(&current, "entries"), Some(2));
    assert_eq!(current.get("wrote"), Some(&Json::Bool(true)));
    assert_eq!(current.get("rebuilt"), Some(&Json::Bool(false)));
    assert_eq!(
        int(&current, "checkpoint_through"),
        int(&current, "through")
    );
    assert_ne!(
        text(&current, "checkpoint_digest"),
        text(&initial, "checkpoint_digest")
    );
    ok(&["verify", "registers", "--period", period, "--json"]);
    let balance_before = report(&book, &["tb", "--period", period, "--json"]);
    assert_cash_credits(&balance_before, "30.00 USD");
    let no_op = doc(&ok(&advance));
    assert_eq!(no_op.get("wrote"), Some(&Json::Bool(false)));
    assert_eq!(no_op.get("recorded_at"), Some(&Json::Null));
    assert_eq!(no_op.get("checkpoint_through"), Some(&Json::Null));
    assert_eq!(no_op.get("checkpoint_digest"), Some(&Json::Null));
    assert_eq!(no_op.get("recovered_from"), Some(&Json::Null));
    assert_eq!(int(&no_op, "entries_decoded"), Some(0));
    assert_eq!(int(&no_op, "from"), int(&current, "through"));
    assert_eq!(int(&no_op, "through"), int(&current, "through"));
    assert_eq!(text(&no_op, "fold_digest"), text(&current, "fold_digest"));
    assert_eq!(
        report(&book, &["tb", "--period", period, "--json"]),
        balance_before
    );
    assert!(ok(&["registers", "advance", "--period", period]).contains("already current"));

    // Mutate only disposable maintenance metadata via the real substrate.
    // Advancing must preserve the evidence of damage instead of repairing it.
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
        ))
        .unwrap();
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        fa_registers::maintainer::state_vid(book_id, period),
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
    );
    let damaged_at = runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
    drop(db);
    let damaged_balance = report(&book, &["tb", "--period", period, "--json"]);
    assert_cash_credits(&damaged_balance, "30.00 USD");
    let (code, verification, err) = fa(
        Some(&book),
        &["verify", "registers", "--period", period, "--json"],
    );
    assert_eq!(code, 8, "{verification}\n{err}");
    let error = doc(&verification);
    let [check] = error.get("detail").unwrap().as_arr().unwrap() else {
        panic!("one corrupt period expected: {verification}");
    };
    assert_eq!(text(check, "cache_status"), "corrupt");
    assert_eq!(check.get("verified_through"), Some(&Json::Null));
    assert!(arr(&robot_line(&verification), "next_actions").is_empty());
    let (code, mixed, err) = fa(
        Some(&book),
        &[
            "verify",
            "registers",
            "--period",
            "FY2026-P01",
            "--period",
            period,
            "--json",
        ],
    );
    assert_eq!(code, 8, "{mixed}\n{err}");
    let error = doc(&mixed);
    let checks = arr(&error, "detail");
    assert_eq!(checks.len(), 2);
    assert_eq!(text(&checks[0], "period"), "FY2026-P01");
    assert_eq!(text(&checks[0], "cache_status"), "verified");
    assert_eq!(checks[0].get("stale"), Some(&Json::Bool(true)));
    assert_eq!(int(&checks[0], "lag_entries"), Some(1));
    assert_eq!(text(&checks[1], "cache_status"), "corrupt");
    assert!(arr(&robot_line(&mixed), "next_actions").is_empty());
    assert!(text(&error, "fix").contains("--period FY2026-P03 --yes --json"));
    assert!(!text(&error, "fix").contains("FY2026-P01"));
    let (code, out, err) = fa(Some(&book), &advance);
    assert_eq!(code, 8, "{out}\n{err}");
    let refusal = doc(&out);
    assert_eq!(text(&refusal, "class"), "verification");
    assert!(text(&refusal, "message").contains("register cache drift"));
    assert!(text(&refusal, "fix").contains("fa verify registers --period FY2026-P03 --json"));
    assert!(text(&refusal, "fix").contains("--yes"));
    assert_eq!(
        report(&book, &["tb", "--period", period, "--json"]),
        damaged_balance
    );
    let reopened = Book::open_dir(&book, keys.clone(), Entropy::deterministic(57)).unwrap();
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert_eq!(
        book_head(&reopened),
        damaged_at,
        "refusal published nothing"
    );
    assert!(
        !reopened
            .verify_registers(&read_cap, period)
            .unwrap()
            .unwrap()
            .is_green()
    );
    drop(reopened);

    // A fiscal-year selector includes the three special periods as well as
    // the twelve normal periods, in canonical code order. The command
    // publishes each preceding period before the damaged March refusal.
    // Those successes remain durable; retrying must not duplicate writes.
    let year_periods = [
        "FY2026-A1",
        "FY2026-CLOSE",
        "FY2026-OPEN",
        "FY2026-P01",
        "FY2026-P02",
        "FY2026-P03",
        "FY2026-P04",
        "FY2026-P05",
        "FY2026-P06",
        "FY2026-P07",
        "FY2026-P08",
        "FY2026-P09",
        "FY2026-P10",
        "FY2026-P11",
        "FY2026-P12",
    ];
    let preceding = &year_periods[..5];
    assert_eq!(year_periods[preceding.len()], period);
    let yearly = ["registers", "advance", "--fiscal-year", "2026", "--json"];
    let (code, partial, err) = fa(Some(&book), &yearly);
    assert_eq!(code, 8, "{partial}\n{err}");
    let lines: Vec<_> = partial.lines().collect();
    assert_eq!(
        lines.len(),
        preceding.len() + 1,
        "special periods, January, February, then March refusal: {partial}"
    );
    let mut last_published = None;
    for (line, &earlier) in lines[..preceding.len()].iter().zip(preceding) {
        assert_eq!(field(line, "event"), Some("registers_advanced"));
        let data = doc(line);
        assert_eq!(text(&data, "period"), earlier);
        assert_eq!(data.get("wrote"), Some(&Json::Bool(true)));
        last_published = int(&data, "recorded_at");
        ok(&["verify", "registers", "--period", earlier, "--json"]);
    }
    let refusal_line = lines[preceding.len()];
    let failed = json::parse(refusal_line).unwrap();
    assert_eq!(field(refusal_line, "event"), Some("error"));
    assert_eq!(
        failed.get("coordinate").unwrap().get("effective"),
        Some(&Json::Str(format!("period:{period}")))
    );
    assert_eq!(
        text(doc(refusal_line).get("detail").unwrap(), "period"),
        period
    );
    let reopened = Book::open_dir(&book, keys, Entropy::deterministic(57)).unwrap();
    assert_eq!(
        Some(i128::from(book_head(&reopened).0)),
        last_published,
        "the failing March period published nothing after February"
    );
    assert!(
        !reopened
            .verify_registers(&read_cap, period)
            .unwrap()
            .unwrap()
            .is_green()
    );
    drop(reopened);
    assert_eq!(
        fa(
            Some(&book),
            &["registers", "materialize", "--period", period, "--json"]
        )
        .0,
        7
    );
    ok(&[
        "registers",
        "materialize",
        "--period",
        period,
        "--yes",
        "--json",
    ]);
    ok(&["verify", "registers", "--period", period, "--json"]);
    assert_eq!(doc(&ok(&advance)).get("wrote"), Some(&Json::Bool(false)));
    let resumed = ok(&yearly);
    assert_eq!(resumed.lines().count(), year_periods.len(), "{resumed}");
    for (index, (line, expected_period)) in resumed.lines().zip(year_periods).enumerate() {
        assert_eq!(field(line, "event"), Some("registers_advanced"));
        let data = doc(line);
        assert_eq!(text(&data, "period"), expected_period);
        let already_maintained = index <= preceding.len();
        assert_eq!(data.get("wrote"), Some(&Json::Bool(!already_maintained)));
        if already_maintained {
            assert_eq!(data.get("recorded_at"), Some(&Json::Null));
        }
    }
    ok(&["verify", "registers", "--fiscal-year", "2026", "--json"]);
    // Both a wrong value and a malformed column are verification findings;
    // they carry a repair command, never an automatic advance suggestion.
    for bad_amount in [
        CanonicalScalar::bytes(2_999i128.to_le_bytes().to_vec()).unwrap(),
        CanonicalScalar::Int(2_999),
    ] {
        let malformed = matches!(&bad_amount, CanonicalScalar::Int(_));
        let mut db = runtime
            .block_on(Database::open(
                &ctx.commit(),
                &book.join("store"),
                DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
            ))
            .unwrap();
        let key = fa_registers::CellKey {
            account: fa_model::account_vid(book_id, "1000"),
            unit_id: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap()
                .0,
            period: period.into(),
        };
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        batch.set_vertex_property(
            fa_registers::register_vid(book_id, &key),
            property::CREDITS_POSTED,
            Some(bad_amount),
        );
        runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
        drop(db);
        let (code, verification, err) = fa(
            Some(&book),
            &["verify", "registers", "--period", period, "--json"],
        );
        assert_eq!(code, 8, "{verification}\n{err}");
        let error = doc(&verification);
        if malformed {
            assert!(text(error.get("detail").unwrap(), "problem").contains("expected Bytes"));
        } else {
            let check = &error.get("detail").unwrap().as_arr().unwrap()[0];
            assert_eq!(text(check, "cache_status"), "corrupt");
            assert_eq!(check.get("verified_through"), Some(&Json::Null));
            assert!(!arr(check, "drift").is_empty());
        }
        assert!(text(&error, "cite").contains("FA-INV-04"));
        assert!(
            text(&error, "fix")
                .contains("fa registers materialize --period FY2026-P03 --yes --json")
        );
        assert!(arr(&robot_line(&verification), "next_actions").is_empty());
        assert_eq!(
            fa(
                Some(&book),
                &["registers", "materialize", "--period", period, "--json"]
            )
            .0,
            7
        );
        ok(&[
            "registers",
            "materialize",
            "--period",
            period,
            "--yes",
            "--json",
        ]);
        ok(&["verify", "registers", "--period", period, "--json"]);
    }

    // An undecodable journal payload is a foundation error, not a cache
    // mismatch. Use an uninitialized new period so the verifier reads HEAD.
    ok(&["period", "create", "--fiscal-year", "2027", "--json"]);
    let verify_new = ["verify", "registers", "--period", "FY2027-P03", "--json"];
    let empty = ok(&verify_new);
    assert_eq!(
        text(&arr(&doc(&empty), "periods")[0], "cache_status"),
        "uninitialized"
    );
    assert!(empty.contains("initialize it with fa registers advance --period FY2027-P03 --json"));
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
        ))
        .unwrap();
    let entry = db
        .vertices()
        .unwrap()
        .into_iter()
        .find(|row| row.labels.contains(&fa_model::symbols::label::ENTRY))
        .unwrap()
        .vid;
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        entry,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
    );
    runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
    drop(db);
    let (code, refusal, err) = fa(Some(&book), &verify_new);
    assert_eq!(
        code, 5,
        "model decode stays a foundation failure: {refusal}\n{err}"
    );
    assert_eq!(text(&doc(&refusal), "class"), "foundation");
    Ok(())
}

/// fa-giar: a correction is one atomic pair. `fa reverse --replace-with`
/// commits the exact reversal and the corrected Replacement at one sequence
/// under one reason; an exact retry writes nothing; unsupported drafts
/// are refused before anything is published; and a
/// Replacement posted alone names this command as its fix.
#[test]
fn reverse_with_a_replacement_posts_one_atomic_correction() -> std::io::Result<()> {
    let dir = tmp("correction")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Fix Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"inv-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let vid = field(&out, "vid").unwrap().to_string();
    let corrected = write(
        &dir,
        "corrected.json",
        r#"{"description":"rent, corrected","legs":[{"side":"debit","account":"6000","amount":"12.00 USD"},{"side":"credit","account":"1000","amount":"12.00 USD"}]}"#,
    );
    let with_class = write(
        &dir,
        "with-class.json",
        r#"{"class":"Original","legs":[{"side":"debit","account":"6000","amount":"12.00 USD"},{"side":"credit","account":"1000","amount":"12.00 USD"}]}"#,
    );

    // Refused before anything is published.
    let before = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    for (extra, replacement, expected_code, expected) in [
        (vec!["--draft", "d1"], corrected.as_str(), 3, "FA-REF-157"),
        (vec![], with_class.as_str(), 2, "takes no `class`"),
    ] {
        let mut args = vec![
            "reverse",
            vid.as_str(),
            "--reason",
            "WrongAmount",
            "--replace-with",
            replacement,
            "--evidence",
            &ev,
            "--json",
        ];
        args.extend(extra);
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, expected_code, "{args:?}\n{out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{out}");
        assert!(out.contains(expected), "{expected}: {out}");
    }
    assert_eq!(
        report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        before
    );

    let args = [
        "reverse",
        vid.as_str(),
        "--reason",
        "WrongAmount",
        "--replace-with",
        corrected.as_str(),
        "--evidence",
        &ev,
        "--json",
    ];
    let (code, out, err) = fa(Some(&book), &args);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("corrected"), "{out}");
    assert_eq!(field(&out, "target"), Some(vid.as_str()));
    assert_eq!(field(&out, "reason"), Some("WrongAmount"));
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    assert_eq!(field(&out, "reversal_period"), Some("FY2026-P03"));
    assert_eq!(field(&out, "replacement_period"), Some("FY2026-P03"));
    let reversal = field(&out, "reversal").unwrap().to_string();
    let replacement = field(&out, "replacement").unwrap().to_string();
    let recorded_at = field(&out, "recorded_at").unwrap().to_string();
    assert_ne!(reversal, replacement);

    // Both entries cite the target, one as its reversal, one as its
    // replacement, under the same reason, and both landed at one sequence.
    for (entry, kind) in [(&reversal, "Reverses"), (&replacement, "Replaces")] {
        let (code, shown, err) = fa(Some(&book), &["entry", "show", entry, "--json"]);
        assert_eq!(code, 0, "{shown}\n{err}");
        let shown = doc(&shown);
        let lineage = arr(&shown, "supersedes");
        assert_eq!(lineage.len(), 1, "{entry}");
        assert_eq!(text(&lineage[0], "entry"), vid);
        assert_eq!(text(&lineage[0], "kind"), kind);
        assert_eq!(text(&lineage[0], "reason"), "WrongAmount");
        assert_eq!(
            int(&shown, "recorded_at").map(|n| n.to_string()),
            Some(recorded_at.clone()),
            "{entry}"
        );
    }
    // Only the corrected amount remains in effect.
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    for (code_, debits, credits) in [
        ("1000", "10.00 USD", "22.00 USD"),
        ("6000", "22.00 USD", "10.00 USD"),
    ] {
        let row = tb
            .split('{')
            .find(|row| field(row, "code") == Some(code_))
            .expect("account row in trial balance");
        assert_eq!(field(row, "debits"), Some(debits), "{tb}");
        assert_eq!(field(row, "credits"), Some(credits), "{tb}");
    }

    // An exact retry writes nothing and names the recorded pair.
    let (code, out, err) = fa(Some(&book), &args);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("corrected"), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"));
    assert_eq!(field(&out, "reversal"), Some(reversal.as_str()));
    assert_eq!(field(&out, "replacement"), Some(replacement.as_str()));
    assert_eq!(field(&out, "replacement_period"), Some("null"));
    assert_eq!(
        report(&book, &["tb", "--period", "FY2026-P03", "--json"]),
        tb
    );

    // A Replacement alone is refused, and the refusal names this command.
    let alone = write(
        &dir,
        "alone.json",
        r#"{"class":"Replacement","effective_date":"2026-03-15","idempotency_key":"alone","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &alone, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-160"), "{out}");
    assert!(out.contains("--replace-with"), "{out}");
    Ok(())
}

/// Plan §4.3, §5.6: an account's life cycle after the chart is installed,
/// each step one journaled SchemaChange. `open` admits legs from its first
/// day. `close` needs a zero balance, then refuses legs on or after its day
/// while the history stays. `promote` turns a leaf into a summary account.
/// An exact retry records nothing new, and no date defaults to today.
#[test]
fn chart_open_close_and_promote_are_journaled_lifecycle_controls() -> std::io::Result<()> {
    let dir = tmp("chart-lifecycle")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Chart Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, date: &str, account: &str| -> (i32, String) {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","description":"{key}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{account}","amount":"3.00 USD"}},{{"side":"credit","account":"1000","amount":"3.00 USD"}}]}}"#
            ),
        );
        let (code, out, _) = fa(
            Some(&book),
            &["post", "--intent", &intent, "--evidence", &ev, "--json"],
        );
        (code, out)
    };
    let office = write(
        &dir,
        "office.json",
        r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#,
    );

    // No date defaults to today; a chart is not an account.
    let (code, out, _) = fa(Some(&book), &["chart", "open", &office, "--json"]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["chart", "open", &chart, "--opened", "2026-03-01", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    let (code, out) = post("before-open", "2026-03-05", "6100");
    assert_ne!(code, 0, "no account 6100 yet: {out}");

    let open = ["chart", "open", &office, "--opened", "2026-03-01", "--json"];
    let (code, out, err) = fa(Some(&book), &open);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("account_lifecycle"), "{out}");
    assert_eq!(field(&out, "action"), Some("open"));
    assert_eq!(field(&out, "code"), Some("6100"));
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    let control = field(&out, "control_entry").unwrap().to_string();
    let (code, out, _) = fa(Some(&book), &open);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"));
    assert_eq!(field(&out, "control_entry"), Some(control.as_str()));
    let (code, listed, _) = fa(Some(&book), &["chart", "list", "--json"]);
    assert_eq!(code, 0, "{listed}");
    assert!(listed.contains("\"6100\""), "{listed}");
    let (code, out) = post("office-1", "2026-03-05", "6100");
    assert_eq!(code, 0, "{out}");
    let office_1 = field(&out, "vid").unwrap().to_string();

    // An account closes only at a zero balance in every unit (plan §5.6):
    // refused while office-1 stands, admitted once it is reversed. Closing
    // then refuses legs on or after the day.
    let close = ["chart", "close", "6100", "--on", "2026-03-20", "--json"];
    let (code, out, _) = fa(Some(&book), &close);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("zero balance"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["reverse", &office_1, "--reason", "Duplicate", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = fa(Some(&book), &close);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "action"), Some("close"));
    let (code, out) = post("office-late", "2026-03-25", "6100");
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-002"), "{out}");
    assert!(out.contains("outside its effective interval"), "{out}");
    // The write kernel checks the account under its own write authority
    // (9c201c91 removed the CLI's unscoped chart pre-read), so an unknown
    // account is the registered FA-REF-004 refusal, not a usage error.
    let (code, out, _) = fa(
        Some(&book),
        &["chart", "close", "9999", "--on", "2026-03-20", "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-004"), "{out}");

    // Promotion makes the leaf a summary: it takes no legs from that day.
    let (code, out, _) = fa(
        Some(&book),
        &["chart", "promote", "6000", "--on", "2026-03-01", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "action"), Some("promote"));
    let (code, out) = post("rent-after", "2026-03-15", "6000");
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-002"), "{out}");
    Ok(())
}

/// fa-r8zg.51: `fa chart side` turns an account opened with the wrong normal
/// side while nothing is posted to it. The default key tells an exact retry,
/// which records nothing, from a later correction of a second mistake.
#[test]
fn chart_side_corrects_an_unused_account_and_repeats_are_recognised() -> std::io::Result<()> {
    let dir = tmp("chart-side")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Side Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1590","name":"Accumulated depreciation","type":"Asset","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    let shown = || {
        let (code, out, _) = fa(Some(&book), &["chart", "show", "1590", "--json"]);
        assert_eq!(code, 0, "{out}");
        field(&out, "normal_side").unwrap_or_default().to_string()
    };
    let side = |side: &str| {
        let (code, out, err) = fa(Some(&book), &["chart", "side", "1590", side, "--json"]);
        assert_eq!(code, 0, "{out}\n{err}");
        assert_eq!(field(&out, "event"), Some("account_lifecycle"), "{out}");
        assert_eq!(field(&out, "action"), Some("side"));
        assert_eq!(field(&out, "code"), Some("1590"));
        (
            field(&out, "control_entry").unwrap().to_string(),
            field(&out, "already_recorded") == Some("true"),
        )
    };

    assert_eq!(shown(), "debit");
    for args in [
        &["chart", "side", "1590", "--json"][..],
        &["chart", "side", "1590", "left", "--json"],
        &["chart", "side", "1590", "debit", "--json"],
        &[
            "chart",
            "side",
            "1590",
            "credit",
            "--on",
            "2026-03-01",
            "--json",
        ],
    ] {
        let (code, out, _) = fa(Some(&book), args);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    assert_eq!(shown(), "debit");

    let (first, recorded) = side("credit");
    assert!(!recorded);
    assert_eq!(shown(), "credit");
    assert_eq!(side("credit"), (first.clone(), true), "an exact retry");
    let (back, recorded) = side("debit");
    assert!(!recorded);
    assert_eq!(shown(), "debit");
    assert_eq!(side("debit"), (back.clone(), true), "an exact retry");
    let (again, recorded) = side("credit");
    assert!(
        !recorded,
        "a later correction is not the first one repeated"
    );
    assert_eq!(shown(), "credit");
    assert!(again != first && again != back);
    let (code, out, _) = fa(Some(&book), &["chart", "side", "1599", "credit", "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-004"), "{out}");
    let (code, human, _) = fa(Some(&book), &["chart", "side", "1590", "debit"]);
    assert_eq!(code, 0, "{human}");
    assert!(
        human.contains("account 1590 is now debit-normal"),
        "{human}"
    );
    Ok(())
}

/// fa-formats on the product surface (plan §8.6, §15.9): `fa export` writes
/// the trial balance's selection in every interop format. Each export
/// re-imports through fa-formats' own reader (to the same content digest
/// where formats.toml promises identity), its legs refold to `fa tb`, a
/// pending hold is not posted activity, and an --out path is never reused.
#[test]
fn export_writes_the_trial_balance_selection_in_every_interop_format() -> std::io::Result<()> {
    let dir = tmp("export")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Export Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    for (key, date, amount) in [
        ("rent-1", "2026-03-15", "10.00"),
        ("rent-2", "2026-03-20", "2.50"),
    ] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","description":"rent {key}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
            ),
        );
        let (code, out, _) = fa(
            Some(&book),
            &["post", "--intent", &intent, "--evidence", &ev, "--json"],
        );
        assert_eq!(code, 0, "{out}");
    }
    let hold = write(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-03-10","description":"PO hold","idempotency_key":"hold-1","legs":[{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1000","amount":"80.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["reserve", "--intent", &hold, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");

    // One selection, every format: the inline content re-imports through
    // fa-formats' own reader to the export's content digest.
    let units = fa_formats::UnitCatalog::embedded().expect("embedded units");
    let mut digests = BTreeSet::new();
    for format in ["ads", "saft", "csv-gl", "beancount", "hledger"] {
        let (code, out, err) = fa(
            Some(&book),
            &["export", format, "--period", "FY2026-P03", "--json"],
        );
        assert_eq!(code, 0, "{format}: {out}\n{err}");
        assert_eq!(field(&out, "event"), Some("journal_exported"), "{out}");
        let envelope = robot_line(&out);
        assert_eq!(
            text(
                envelope.get("coordinate").expect("export coordinate"),
                "effective"
            ),
            "as-of:2026-03-31",
            "{out}"
        );
        let exported = doc(&out);
        let data = &exported;
        assert_eq!(text(data, "format"), format);
        assert_eq!(text(data, "effective_through"), "2026-03-31");
        assert_eq!(
            int(data, "entries"),
            Some(2),
            "the hold is not posted: {out}"
        );
        assert_eq!(int(data, "accounts"), Some(2));
        let content_digest = text(data, "content_digest").to_string();
        digests.insert(content_digest.clone());
        let files = arr(data, "files");
        let content = |name: &str| -> String {
            files
                .iter()
                .find(|f| text(f, "name") == name)
                .map(|f| text(f, "content").to_string())
                .unwrap_or_else(|| panic!("{format}: no file {name} in {out}"))
        };
        let reimported = match format {
            "ads" => {
                assert_eq!(files.len(), 4, "{out}");
                fa_formats::ads::read_ads_package(
                    &fa_formats::ads::AdsPackage {
                        chart_of_accounts: content("Chart_of_Accounts.txt"),
                        gl_detail: content("GL_Detail.txt"),
                        trial_balance: content("Trial_Balance.txt"),
                        certificate_toml: content("ADS_Coordinate_Certificate.toml"),
                    },
                    &units,
                )
            }
            "saft" => fa_formats::saft::read_saft_xml(&content("SAF-T.xml"), &units),
            "csv-gl" => fa_formats::csv_gl::read_csv_gl(&content("gl.csv"), &units),
            "beancount" => {
                fa_formats::beancount::read_beancount(&content("journal.beancount"), &units)
            }
            _ => fa_formats::beancount::read_hledger(&content("journal.hledger"), &units),
        }
        .unwrap_or_else(|e| panic!("{format} re-import: {e}"));
        // registries/formats.toml promises export→import identity for the
        // audit standards and the CSV extract; Beancount and hledger are
        // balance-differential formats, checked by the refold below.
        if matches!(format, "ads" | "saft" | "csv-gl") {
            assert_eq!(
                hex_of(&reimported.coordinate.content_digest),
                content_digest,
                "{format}: export→import identity"
            );
        }
        // The exported legs refold to the trial balance: 12.50 of rent
        // paid, and nothing of the 80.00 hold.
        let mut debits = 0i128;
        let mut credits = 0i128;
        for entry in &reimported.entries {
            for leg in &entry.legs {
                match (leg.account_code.as_str(), leg.side) {
                    ("6000", fa_money::Side::Debit) => debits += leg.amount.mantissa,
                    ("1000", fa_money::Side::Credit) => credits += leg.amount.mantissa,
                    other => panic!("{format}: unexpected leg {other:?}"),
                }
            }
        }
        assert_eq!((debits, credits), (1250, 1250), "{format}");
    }
    // The NDJSON GL stream has no reader: its own verifier checks the
    // header, one row per exported leg, and the footer's count; a
    // truncated stream (no footer) is refused.
    let (code, out, err) = fa(
        Some(&book),
        &["export", "ndjson", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let exported = doc(&out);
    digests.insert(text(&exported, "content_digest").to_string());
    let stream = arr(&exported, "files")
        .iter()
        .find(|f| text(f, "name") == "gl.ndjson")
        .map(|f| text(f, "content").to_string())
        .unwrap_or_else(|| panic!("no gl.ndjson in {out}"));
    assert_eq!(
        fa_formats::csv_gl::verify_ndjson_gl_stream(&stream).ok(),
        Some(4)
    );
    // The header carries what the certificate binds, so the certificate
    // digest is recomputed from the stream alone.
    let header = json::parse(stream.lines().next().unwrap_or_default()).unwrap_or(Json::Null);
    let hex32 = |key: &str| -> [u8; 32] {
        let h = text(&header, key);
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(h.get(2 * i..2 * i + 2).unwrap_or("zz"), 16).unwrap_or(0);
        }
        out
    };
    let int_of = |key: &str| {
        int(&header, key)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0)
    };
    let recomputed = fa_formats::ExportCoordinate::compute(
        text(&header, "book_name"),
        text(&header, "base_unit"),
        u8::try_from(int_of("base_unit_scale")).unwrap_or(0),
        fa_time::DateDay::parse(text(&header, "effective_through")).expect("a date"),
        int_of("known_at_seq"),
        int_of("entry_count"),
        hex32("content_digest"),
    );
    assert_eq!(
        recomputed.certificate_digest,
        hex32("certificate_digest"),
        "{stream}"
    );
    assert_eq!(
        text(&header, "content_digest"),
        text(&exported, "content_digest")
    );
    let first_row = json::parse(stream.lines().nth(1).unwrap_or_default()).unwrap_or(Json::Null);
    assert!(int(&first_row, "entry_class").is_some(), "{stream}");
    let truncated: String = stream
        .lines()
        .filter(|l| !l.contains("gl_stream_footer"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(fa_formats::csv_gl::verify_ndjson_gl_stream(&truncated).is_err());
    assert_eq!(digests.len(), 1, "every format exports one selection");
    let (code, selected, err) = fa(
        Some(&book),
        &["export", "csv-gl", "--as-of", "2026-03-16", "--json"],
    );
    assert_eq!(code, 0, "{selected}\n{err}");
    let envelope = robot_line(&selected);
    assert_eq!(
        text(
            envelope.get("coordinate").expect("export coordinate"),
            "effective"
        ),
        "as-of:2026-03-16"
    );
    let selected = doc(&selected);
    assert_eq!(text(&selected, "effective_through"), "2026-03-16");
    assert_eq!(int(&selected, "entries"), Some(1));
    let tb = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let rent = tb
        .split('{')
        .find(|row| field(row, "code") == Some("6000"))
        .expect("rent row");
    assert_eq!(field(rent, "debits"), Some("12.50 USD"), "{tb}");

    // --out writes new files (a new directory for ads) and never reuses a path.
    let package = dir.join("ads-out").display().to_string();
    let (code, out, err) = fa(
        Some(&book),
        &[
            "export",
            "ads",
            "--as-of",
            "2026-03-31",
            "--out",
            &package,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    for name in [
        "Chart_of_Accounts.txt",
        "GL_Detail.txt",
        "Trial_Balance.txt",
        "ADS_Coordinate_Certificate.toml",
    ] {
        assert!(dir.join("ads-out").join(name).is_file(), "{name}");
    }
    assert!(
        !out.contains("GL_Account_Number|"),
        "content stays on disk: {out}"
    );
    let (code, out, _) = fa(
        Some(&book),
        &[
            "export",
            "ads",
            "--as-of",
            "2026-03-31",
            "--out",
            &package,
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    let csv = dir.join("gl.csv").display().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
            "--out",
            &csv,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
            "--out",
            &csv,
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");

    // Usage: one format, and exactly one of --period / --as-of.
    for args in [
        vec!["export", "pdf", "--period", "FY2026-P03", "--json"],
        vec!["export", "ads", "--json"],
        vec![
            "export",
            "ads",
            "--period",
            "FY2026-P03",
            "--as-of",
            "2026-03-31",
            "--json",
        ],
    ] {
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    let (code, out, _) = fa(
        Some(&book),
        &["export", "ads", "--period", "FY2099-P01", "--json"],
    );
    assert_eq!(code, 7, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-021"), "{out}");
    Ok(())
}
/// fa-lzrn (plan §16, export then import is the identity): `fa verify
/// export` re-reads every format with its reader, selects the book again at
/// the export's own coordinate, and requires each file byte for byte. An
/// export keeps verifying after the book moves on, because its coordinate is
/// historical. Planted, each refused with exit 8:
/// - a tampered amount;
/// - a byte the reader tolerates (an appended blank line);
/// - another book's export.
///
/// Malformed calls are usage errors.
#[test]
fn verify_export_proves_every_format_against_the_book_at_its_coordinate() -> std::io::Result<()> {
    let dir = tmp("verify-export")?;
    let ok = |book: &Path, args: &[&str]| -> String {
        let (code, out, err) = fa(Some(book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let post = |book: &Path, ev: &str, key: &str, date: &str, legs: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","description":"{key}","idempotency_key":"{key}","legs":[{legs}]}}"#
            ),
        );
        ok(
            book,
            &["post", "--intent", &intent, "--evidence", ev, "--json"],
        );
    };
    let rent = r#"{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}"#;
    let sale = r#"{"side":"debit","account":"1000","amount":"25.00 USD"},{"side":"credit","account":"4000","amount":"25.00 USD"}"#;
    let open = |book: &Path, name: &str| -> String {
        ok(book, &["book", "create", "--name", name, "--json"]);
        ok(book, &["chart", "import", &chart, "--json"]);
        ok(
            book,
            &["period", "create", "--fiscal-year", "2026", "--json"],
        );
        ok(book, &["period", "open", "FY2026-P03", "--json"]);
        source_doc(&dir, book)
    };
    let book = dir.join("book");
    let ev = open(&book, "Verify Co");
    post(&book, &ev, "rent-1", "2026-03-15", rent);
    post(&book, &ev, "sale-1", "2026-03-20", sale);

    // Every format verifies at its coordinate, with what its reader re-reads.
    let mut exported = Vec::new();
    for (format, name, reread) in [
        ("ads", "ads", "journal"),
        ("saft", "export.saft.xml", "journal"),
        ("csv-gl", "export.csv", "journal"),
        ("beancount", "export.beancount", "balances"),
        ("hledger", "export.hledger", "balances"),
        ("ndjson", "export.ndjson", "framing"),
        ("xbrl", "export.xbrl", "coordinate"),
    ] {
        let path = dir.join(name).display().to_string();
        let created = ok(
            &book,
            &[
                "export",
                format,
                "--period",
                "FY2026-P03",
                "--out",
                &path,
                "--json",
            ],
        );
        let envelope = robot_line(&created);
        assert_eq!(
            text(
                envelope.get("coordinate").expect("export coordinate"),
                "effective"
            ),
            "as-of:2026-03-31",
            "{created}"
        );
        let out = ok(&book, &["verify", "export", format, &path, "--json"]);
        for response in [&created, &out] {
            let parsed = robot_line(response);
            let Some(Json::Arr(warnings)) = parsed.get("warnings") else {
                panic!("missing warnings in {response}");
            };
            assert_eq!(
                warnings
                    .iter()
                    .filter_map(Json::as_str)
                    .any(|text| text.contains("OECD SAF-T 2.00 requires a Journal parent")),
                format == "saft",
                "{response}"
            );
        }
        let envelope = robot_line(&out);
        assert_eq!(
            text(
                envelope.get("coordinate").expect("verified coordinate"),
                "effective"
            ),
            "as-of:2026-03-31",
            "{out}"
        );
        assert_eq!(field(&out, "event"), Some("export_verified"), "{out}");
        assert_eq!(field(&out, "format"), Some(format), "{out}");
        assert_eq!(field(&out, "reread"), Some(reread), "{out}");
        assert_eq!(field(&out, "entries"), Some("2"), "{out}");
        assert_eq!(
            field(&out, "effective_through"),
            Some("2026-03-31"),
            "{out}"
        );
        if format == "xbrl" {
            let xbrl_xml = std::fs::read_to_string(&path).expect("read exported xbrl");
            assert!(
                xbrl_xml.contains("<xbrli:startDate>2026-01-01</xbrli:startDate>")
                    && xbrl_xml.contains("<xbrli:endDate>2026-03-31</xbrli:endDate>"),
                "fa export xbrl must emit a duration context for income-statement activity: {xbrl_xml}"
            );
            assert!(
                xbrl_xml.contains("<xbrli:instant>2026-03-31</xbrli:instant>"),
                "fa export xbrl must emit an instant context for balance-sheet stocks: {xbrl_xml}"
            );
            assert!(
                !xbrl_xml.contains("CurrentPeriodNetIncome"),
                "fa export xbrl must not emit non-US-GAAP CurrentPeriodNetIncome: {xbrl_xml}"
            );
        }
        exported.push((format, path));
    }

    // The book moves on; each export still verifies at its own coordinate.
    post(&book, &ev, "rent-2", "2026-03-25", rent);
    for (format, path) in &exported {
        let out = ok(&book, &["verify", "export", format, path, "--json"]);
        assert_eq!(field(&out, "entries"), Some("2"), "{format}: {out}");
        let envelope = robot_line(&out);
        assert_eq!(
            text(
                envelope
                    .get("coordinate")
                    .expect("historical export coordinate"),
                "effective"
            ),
            "as-of:2026-03-31",
            "{format}: {out}"
        );
    }

    // Planted: a tampered amount, a byte the reader tolerates, and another
    // book's export, each a verification failure naming what failed.
    let csv = dir.join("export.csv");
    let tampered = std::fs::read_to_string(&csv)?.replacen("25.00", "26.00", 1);
    let tampered = write(&dir, "tampered.csv", &tampered);
    let padded = format!(
        "{}\n",
        std::fs::read_to_string(dir.join("export.beancount"))?
    );
    let padded = write(&dir, "padded.beancount", &padded);
    let other = dir.join("other");
    let other_ev = open(&other, "Other Co");
    post(&other, &other_ev, "rent-1", "2026-03-15", rent);
    post(&other, &other_ev, "sale-1", "2026-03-20", sale);
    let foreign = dir.join("foreign.csv").display().to_string();
    ok(
        &other,
        &[
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
            "--out",
            &foreign,
            "--json",
        ],
    );
    for (what, format, path, says) in [
        ("tampered amount", "csv-gl", tampered.as_str(), "re-read"),
        (
            "appended blank line",
            "beancount",
            padded.as_str(),
            "differs",
        ),
        (
            "another book",
            "csv-gl",
            foreign.as_str(),
            "not this book's",
        ),
    ] {
        let (code, out, err) = fa(Some(&book), &["verify", "export", format, path, "--json"]);
        assert_eq!(code, 8, "{what}: {out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{what}: {out}");
        assert!(out.contains(says), "{what}: {out}");
    }
    // An ADS package's tables are regular files: links to the real export's
    // tables are refused before anything is read.
    let linked = dir.join("linked-ads");
    std::fs::create_dir(&linked)?;
    for name in [
        "Chart_of_Accounts.txt",
        "GL_Detail.txt",
        "Trial_Balance.txt",
        "ADS_Coordinate_Certificate.toml",
    ] {
        std::os::unix::fs::symlink(dir.join("ads").join(name), linked.join(name))?;
    }
    let linked = linked.display().to_string();
    let path = exported[2].1.as_str();
    for args in [
        vec!["verify", "export", "ads", linked.as_str(), "--json"],
        vec!["verify", "export", "pdf", path, "--json"],
        vec!["verify", "export", "ads", "-", "--json"],
        vec!["verify", "export", "csv-gl", "--json"],
        vec![
            "verify",
            "export",
            "csv-gl",
            path,
            "--as-known-at",
            "1",
            "--json",
        ],
    ] {
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    Ok(())
}

/// XBRL equity follows journaled roles at the export's own prefix, including
/// after a later role removal. A self-consistent replacement role declaration
/// in the delivered XML cannot override the book's history.
#[test]
fn xbrl_equity_uses_historical_roles_and_rejects_resealed_attribution() -> std::io::Result<()> {
    use fa_formats::xbrl::{
        read_xbrl_instance_xml, verify_format_journal_xbrl_xml, write_xbrl_instance_xml,
    };

    let dir = tmp("xbrl-equity-roles")?;
    let book = dir.join("book");
    let run = |args: &[&str], expected: i32| {
        let (code, out, err) = fa(Some(&book), args);
        eprintln!("argv={args:?} exit={code}\nstdout={out}\nstderr={err}");
        assert_eq!(code, expected, "args={args:?}\n{out}\n{err}");
        out
    };
    run(&["book", "create", "--name", "Equity roles", "--json"], 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Parent capital","type":"Equity","unit":"USD"},{"code":"3100","name":"Other equity","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    run(&["chart", "import", &chart, "--json"], 0);
    run(&["period", "create", "--fiscal-year", "2026", "--json"], 0);
    run(&["period", "open", "FY2026-P03", "--json"], 0);
    let evidence = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "capital.json",
        r#"{"effective_date":"2026-03-20","description":"capital and unclosed sales","idempotency_key":"capital","legs":[{"side":"debit","account":"1000","amount":"1050.00 USD"},{"side":"credit","account":"3000","amount":"600.00 USD"},{"side":"credit","account":"3100","amount":"400.00 USD"},{"side":"credit","account":"4000","amount":"50.00 USD"}]}"#,
    );
    run(
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ],
        0,
    );
    let path = dir.join("classified.xbrl").display().to_string();
    run(
        &[
            "export",
            "xbrl",
            "--period",
            "FY2026-P03",
            "--out",
            &path,
            "--json",
        ],
        0,
    );
    let xml = std::fs::read_to_string(&path)?;
    let (coordinate, _) = verify_format_journal_xbrl_xml(&xml).unwrap();
    let value = |xml: &str, concept: &str| {
        read_xbrl_instance_xml(xml)
            .unwrap()
            .facts
            .into_iter()
            .find(|fact| fact.concept == concept)
            .map(|fact| fact.mantissa)
    };
    assert_eq!(value(&xml, "us-gaap:StockholdersEquity"), Some(65_000));
    assert_eq!(value(&xml, "us-gaap:MinorityInterest"), Some(40_000));
    assert_eq!(
        value(
            &xml,
            "us-gaap:StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest"
        ),
        Some(105_000)
    );
    run(&["verify", "export", "xbrl", &path, "--json"], 0);

    run(
        &[
            "chart",
            "role",
            "3100",
            "noncontrolling_interest",
            "--remove",
            "--json",
        ],
        0,
    );
    run(&["verify", "export", "xbrl", &path, "--json"], 0);
    let current = dir.join("unclassified.xbrl").display().to_string();
    run(
        &[
            "export",
            "xbrl",
            "--period",
            "FY2026-P03",
            "--out",
            &current,
            "--json",
        ],
        0,
    );
    let current_xml = std::fs::read_to_string(&current)?;
    assert_eq!(
        value(&current_xml, "us-gaap:StockholdersEquity"),
        Some(105_000)
    );
    assert_eq!(value(&current_xml, "us-gaap:MinorityInterest"), None);
    let old = dir.join("old-coordinate.xbrl").display().to_string();
    run(
        &[
            "export",
            "xbrl",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &coordinate.known_at_seq.to_string(),
            "--out",
            &old,
            "--json",
        ],
        0,
    );
    assert_eq!(std::fs::read_to_string(old)?, xml);

    // Move the claimed minority role to parent-capital account 3000, repair
    // the attribution digest, and alter both facts so every calculation still
    // foots. Only independent historical role reconstruction exposes it.
    let mut altered = read_xbrl_instance_xml(&xml).unwrap();
    for fact in &mut altered.facts {
        match fact.concept.as_str() {
            "us-gaap:StockholdersEquity" => fact.mantissa = 45_000,
            "us-gaap:MinorityInterest" => fact.mantissa = 60_000,
            _ => {}
        }
    }
    let digest = |accounts: &[u8]| {
        fa_model::domain_digest(
            b"fa:xbrl-equity-attribution:v1",
            &[&coordinate.certificate_digest, accounts],
        )
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
    };
    let comment = xml
        .lines()
        .find(|line| line.starts_with("<!-- fa:xbrl-coordinate "))
        .unwrap();
    let comment = comment
        .replace(
            "noncontrolling_accounts=\"33313030\"",
            "noncontrolling_accounts=\"33303030\"",
        )
        .replace(&digest(b"33313030"), &digest(b"33303030"));
    // V2 also binds the equity attribution into the activity/role metadata.
    // Repair that public self-hash too; only book-backed role history is the
    // authority that should reject this otherwise consistent forgery.
    let income = fa_formats::xbrl::read_xbrl_income_attribution(&xml)
        .unwrap()
        .unwrap();
    let income_digest = |accounts: &[u8]| {
        let equity = fa_model::domain_digest(
            b"fa:xbrl-equity-attribution:v1",
            &[&coordinate.certificate_digest, accounts],
        );
        fa_model::domain_digest(
            b"fa:xbrl-income-attribution:v2",
            &[
                &coordinate.certificate_digest,
                &equity,
                b"",
                &income.activity_digest,
            ],
        )
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
    };
    let comment = comment.replace(&income_digest(b"33313030"), &income_digest(b"33303030"));
    let altered_xml =
        write_xbrl_instance_xml(&altered).replacen('\n', &format!("\n{comment}\n"), 1);
    assert!(verify_format_journal_xbrl_xml(&altered_xml).is_ok());
    let tampered = write(&dir, "resealed-attribution.xbrl", &altered_xml);
    run(&["verify", "export", "xbrl", &tampered, "--json"], 8);
    Ok(())
}

/// Plan §7.4 `AS ORIGINALLY REPORTED`: a period's reads pin to its first
/// Lock (no StatementIssuance is journaled yet), never its first Close and
/// never HEAD. A period with no Lock refuses (FA-REF-161) rather than
/// silently answering as currently stated.
#[test]
fn tb_as_originally_reported_pins_the_first_lock_never_the_close() -> std::io::Result<()> {
    let dir = tmp("originally-reported")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Report Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    let march = "FY2026-P03";
    assert_eq!(fa(Some(&book), &["period", "open", march]).0, 0);
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P04"]).0, 0);
    let ev = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"rent-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &intent, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let originally = [
        "tb",
        "--period",
        march,
        "--as-originally-reported",
        "--json",
    ];

    // Usage errors: the switch fixes known-at itself and reads one period.
    for args in [
        vec![
            "tb",
            "--period",
            march,
            "--as-originally-reported",
            "--as-known-at",
            "HEAD",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--period",
            "FY2026-P04",
            "--as-originally-reported",
            "--json",
        ],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            march,
            "--as-originally-reported",
            "--known-at",
            "HEAD",
            "--json",
        ],
        vec![
            "statement",
            "diff",
            "--definition",
            "balance-sheet",
            "--for",
            march,
            "--before",
            "1",
            "--as-originally-reported",
            "--json",
        ],
        vec![
            "explain",
            "balance",
            "6000",
            "--period",
            march,
            "--as-originally-reported",
            "--as-known-at",
            "HEAD",
            "--json",
        ],
        // AS CURRENTLY STATED is a view too: one view, no known-at beside it.
        vec![
            "tb",
            "--period",
            march,
            "--as-currently-stated",
            "--as-originally-reported",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--as-currently-stated",
            "--as-known-at",
            "HEAD",
            "--json",
        ],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            march,
            "--as-currently-stated",
            "--as-issued-to",
            "board",
            "--json",
        ],
        // Balance-only switches are refused, never ignored, elsewhere.
        vec![
            "explain",
            "register",
            "6000",
            "--period",
            march,
            "--as-originally-reported",
            "--json",
        ],
        vec![
            "explain",
            "register",
            "6000",
            "--period",
            march,
            "--as-currently-stated",
            "--json",
        ],
        vec![
            "explain",
            "register",
            "6000",
            "--period",
            march,
            "--certify",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
    }
    let statement = [
        "statement",
        "income-statement",
        "--for",
        march,
        "--compare",
        "FY2026-P04",
        "--as-originally-reported",
        "--json",
    ];
    let explained = [
        "explain",
        "balance",
        "6000",
        "--period",
        march,
        "--as-originally-reported",
        "--json",
    ];
    // fa-wrrw: AS CURRENTLY STATED is the head read, by name. It answers
    // before anything was reported, where AS ORIGINALLY REPORTED refuses.
    for (named, plain) in [
        (
            vec!["tb", "--period", march, "--as-currently-stated", "--json"],
            vec!["tb", "--period", march, "--json"],
        ),
        (
            vec![
                "statement",
                "income-statement",
                "--for",
                march,
                "--compare",
                "FY2026-P04",
                "--as-currently-stated",
                "--json",
            ],
            vec![
                "statement",
                "income-statement",
                "--for",
                march,
                "--compare",
                "FY2026-P04",
                "--json",
            ],
        ),
        (
            vec![
                "explain",
                "balance",
                "6000",
                "--period",
                march,
                "--as-currently-stated",
                "--json",
            ],
            vec!["explain", "balance", "6000", "--period", march, "--json"],
        ),
    ] {
        let (code, stated, err) = fa(Some(&book), &named);
        assert_eq!(code, 0, "{named:?}\n{stated}\n{err}");
        let (code, head, err) = fa(Some(&book), &plain);
        assert_eq!(code, 0, "{plain:?}\n{head}\n{err}");
        assert_eq!(stated, head, "{named:?}");
    }
    // Open, then Closed: nothing was reported yet; never HEAD, never a Close.
    let (code, out, _) = fa(Some(&book), &originally);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-161"), "{out}");
    assert!(out.contains("fa period lock FY2026-P03"), "{out}");
    for args in [&statement[..], &explained[..]] {
        let (code, out, _) = fa(Some(&book), args);
        assert_eq!(code, 3, "{args:?}\n{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-161"), "{out}");
    }
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "close",
            march,
            "--reason",
            "Scheduled",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let closed_at = field(&out, "recorded_at").unwrap().to_string();
    let (code, out, _) = fa(Some(&book), &originally);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-161"), "{out}");
    // fa-5c1: the query profile's view refuses the same way.
    let entries = "MATCH (e:Entry) FOR PERIOD 'FY2026-P03' RETURN COUNT(*) AS entries";
    let reported_entries = format!("{entries} AS ORIGINALLY REPORTED");
    let (code, out, _) = fa(Some(&book), &["query", &reported_entries, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-161"), "{out}");

    // Lock under a second principal's approval.
    let plan = dir.join("lock.plan").display().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--reason",
            "Scheduled",
            "--plan-out",
            &plan,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let digest = field(&out, "proposal_digest").unwrap().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approval = field(&out, "approval_vid").unwrap().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--plan",
            &plan,
            "--approval",
            &approval,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let locked_at = field(&out, "recorded_at").unwrap().to_string();
    assert_ne!(locked_at, closed_at);

    // Later activity elsewhere moves HEAD, not the reported coordinate.
    let april = write(
        &dir,
        "april.json",
        r#"{"effective_date":"2026-04-15","description":"rent","idempotency_key":"rent-4","legs":[{"side":"debit","account":"6000","amount":"7.00 USD"},{"side":"credit","account":"1000","amount":"7.00 USD"}]}"#,
    );
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &april, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let reported = report(&book, &originally);
    assert_eq!(field(&reported, "known_at"), Some(locked_at.as_str()));
    let current = report(&book, &["tb", "--period", march, "--json"]);
    assert_ne!(field(&current, "known_at"), Some(locked_at.as_str()));
    // fa-5c1: so does the query profile. CALL fa.trial_balance AS ORIGINALLY
    // REPORTED is the trial balance read the same way; a native read runs at
    // the lock and answers as it does AS KNOWN AT the lock; certifying it is
    // refused with that sequence, which certifies.
    let query = |statement: &str, extra: &[&str]| {
        let mut args = vec!["query", statement, "--json"];
        args.extend_from_slice(extra);
        fa(Some(&book), &args)
    };
    let (code, called, err) = query(
        "CALL fa.trial_balance FOR PERIOD 'FY2026-P03' AS ORIGINALLY REPORTED",
        &[],
    );
    assert_eq!(code, 0, "{called}\n{err}");
    let (code, tb, err) = fa(Some(&book), &originally);
    assert_eq!(code, 0, "{tb}\n{err}");
    assert_eq!(doc(&called).render(), doc(&tb).render());
    let (code, as_reported, err) = query(&reported_entries, &[]);
    assert_eq!(code, 0, "{as_reported}\n{err}");
    assert_eq!(
        field(&as_reported, "known_at"),
        Some(locked_at.as_str()),
        "{as_reported}"
    );
    let at_lock = format!("{entries} AS KNOWN AT {locked_at}");
    let (code, explicit, err) = query(&at_lock, &[]);
    assert_eq!(code, 0, "{explicit}\n{err}");
    assert_eq!(
        field(&as_reported, "result_digest"),
        field(&explicit, "result_digest")
    );
    let (code, out, _) = query(&reported_entries, &["--certify"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains(&format!("AS KNOWN AT {locked_at}")), "{out}");
    let (code, out, err) = query(&at_lock, &["--certify"]);
    assert_eq!(code, 0, "{out}\n{err}");
    // The same period read explicitly at the lock is the same report.
    assert_eq!(
        report(
            &book,
            &[
                "tb",
                "--period",
                march,
                "--as-known-at",
                &locked_at,
                "--json"
            ]
        ),
        reported
    );

    // The statement and the balance explanation pin the same coordinate.
    // The April comparative is read at that snapshot too, so April's later
    // rent is absent as originally reported and present as currently stated.
    let pinned = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        assert_eq!(field(&out, "known_at"), Some(locked_at.as_str()), "{out}");
        out
    };
    let as_reported = pinned(&statement);
    assert!(!as_reported.contains("7.00 USD"), "{as_reported}");
    let mut at_lock = statement.to_vec();
    at_lock.retain(|arg| *arg != "--as-originally-reported");
    at_lock.splice(at_lock.len() - 1.., ["--known-at", &locked_at, "--json"]);
    assert_eq!(pinned(&at_lock), as_reported);
    at_lock.truncate(at_lock.len() - 3);
    at_lock.push("--json");
    let (code, current, _) = fa(Some(&book), &at_lock);
    assert_eq!(code, 0, "{current}");
    assert!(current.contains("7.00 USD"), "{current}");
    assert_eq!(
        pinned(&explained),
        pinned(&[
            "explain",
            "balance",
            "6000",
            "--period",
            march,
            "--as-known-at",
            &locked_at,
            "--json",
        ])
    );
    // A certified originally-reported statement replays at the pinned prefix.
    let certificate = dir.join("originally.cert").display().to_string();
    let mut certified = statement.to_vec();
    certified.splice(
        certified.len() - 1..,
        ["--certificate-out", &certificate, "--json"],
    );
    pinned(&certified);
    let (code, replayed, err) = fa(Some(&book), &["replay", &certificate, "--json"]);
    assert_eq!(code, 0, "{replayed}\n{err}");
    assert_eq!(field(&replayed, "event"), Some("statement"), "{replayed}");
    assert_eq!(
        field(&replayed, "known_at"),
        Some(locked_at.as_str()),
        "{replayed}"
    );
    Ok(())
}

/// fa-wrrw (plan §7.4, §12.5): `fa statement issue` journals a period's
/// StatementIssuance in two hands: the preparer plans it (`--dry-run`),
/// another principal approves the plan's digest, and the preparer commits
/// exactly that plan. From then on `--as-originally-reported` reads the
/// issued certificate's known-at, ahead of the period's later Lock, and a
/// second issuance never moves it.
#[test]
fn statement_issue_pins_as_originally_reported_to_the_issued_certificate() -> std::io::Result<()> {
    let dir = tmp("statement-issue")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Issuer Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    let march = "FY2026-P03";
    assert_eq!(fa(Some(&book), &["period", "open", march]).0, 0);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, amount: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","description":"rent","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
            ),
        );
        let (code, out, _) = fa(
            Some(&book),
            &["post", "--intent", &intent, "--evidence", &ev, "--json"],
        );
        assert_eq!(code, 0, "{out}");
    };
    post("rent-1", "10.00");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "statement",
            "income-statement",
            "--for",
            march,
            "--certify",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let issued_oid = field(&out, "oid").unwrap_or_default().to_string();
    let certified_at = field(&out, "known_at").unwrap_or_default().to_string();
    // A later March posting, then the period's Lock: without an issuance,
    // as originally reported reads the Lock, which includes it.
    post("rent-2", "5.00");
    let (code, out, _) = fa(
        Some(&book),
        &["period", "close", march, "--reason", "Scheduled", "--yes"],
    );
    assert_eq!(code, 0, "{out}");
    let lock_plan = dir.join("lock.plan").display().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            march,
            "--reason",
            "Scheduled",
            "--plan-out",
            &lock_plan,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let digest = field(&out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    assert_eq!(
        fa(
            Some(&book),
            &[
                "period",
                "lock",
                march,
                "--plan",
                &lock_plan,
                "--approval",
                &approval
            ]
        )
        .0,
        0
    );
    let originally = [
        "tb",
        "--period",
        march,
        "--as-originally-reported",
        "--json",
    ];
    let (code, at_lock, _) = fa(Some(&book), &originally);
    assert_eq!(code, 0, "{at_lock}");
    assert_ne!(field(&at_lock, "known_at"), Some(certified_at.as_str()));
    assert!(at_lock.contains("15.00 USD"), "{at_lock}");

    // Refused before anything is planned or written.
    let (code, out, _) = fa(
        Some(&book),
        &["tb", "--period", march, "--certify", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let tb_oid = field(&out, "oid").unwrap_or_default().to_string();
    let plan_args = |oid: &str| {
        vec![
            "statement".to_string(),
            "issue".into(),
            "--certificate".into(),
            format!("C:{oid}"),
            "--issued-to".into(),
            "auditor".into(),
            "--dry-run".into(),
            "--json".into(),
        ]
    };
    let run = |args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        fa(Some(&book), &args)
    };
    let (code, out, _) = run(&plan_args(&tb_oid));
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-172"), "{out}");
    for bad in [
        vec!["statement", "issue", "--json"],
        vec![
            "statement",
            "issue",
            "--certificate",
            &issued_oid,
            "--issued-to",
            "shareholders",
            "--dry-run",
            "--json",
        ],
        vec![
            "statement",
            "issue",
            "--certificate",
            &issued_oid,
            "--issued-to",
            "auditor",
            "--dry-run",
            "--approval",
            &approval,
            "--json",
        ],
        vec![
            "statement",
            "issue",
            "--plan",
            &lock_plan,
            "--for",
            march,
            "--json",
        ],
        // Each statement command refuses the other's flags, never ignores them.
        vec![
            "statement",
            "issue",
            "--certificate",
            &issued_oid,
            "--issued-to",
            "auditor",
            "--compare",
            "FY2026-P02",
            "--dry-run",
            "--json",
        ],
        vec!["statement", "issuances", "--certify", "--json"],
        vec!["statement", "issuances", "--issued-to", "auditor", "--json"],
        vec![
            "statement",
            "income-statement",
            "--for",
            march,
            "--dry-run",
            "--json",
        ],
        vec![
            "statement",
            "income-statement",
            "--for",
            march,
            "--issued-to",
            "auditor",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &bad);
        assert_eq!(code, 2, "{bad:?}\n{out}\n{err}");
    }

    // Plan, approve in another hand, commit the exact plan.
    let (code, out, _) = run(&plan_args(&issued_oid));
    assert_eq!(code, 0, "{out}");
    let planned = doc(&out);
    let issuance = planned.get("issuance").cloned().unwrap_or(Json::Null);
    assert_eq!(int(&issuance, "ordinal"), Some(1), "{out}");
    assert_eq!(text(&issuance, "period"), march);
    assert_eq!(text(&issuance, "certificate"), issued_oid);
    assert_eq!(
        int(&issuance, "certified_at").map(|n| n.to_string()),
        Some(certified_at.clone())
    );
    assert_eq!(issuance.get("recorded_at"), Some(&Json::Null));
    let plan = write(&dir, "issue.plan", text(&planned, "bytes"));
    let digest = text(&planned, "proposal_digest").to_string();
    let (code, out, _) = fa(
        Some(&book),
        &["statement", "issue", "--plan", &plan, "--json"],
    );
    assert_eq!(code, 7, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-012"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--sign-key",
            &signing_key(&book, "operator"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let own = field(&out, "approval_vid").unwrap_or_default().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "statement",
            "issue",
            "--plan",
            &plan,
            "--approval",
            &own,
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-008"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    let commit = [
        "statement",
        "issue",
        "--plan",
        &plan,
        "--approval",
        &approval,
        "--json",
    ];
    let (code, out, _) = fa(Some(&book), &commit);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("statement_issued"), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("false"), "{out}");
    let (code, out, _) = fa(Some(&book), &commit);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"), "{out}");

    // As originally reported is now the issued certificate's coordinate,
    // ahead of the Lock: rent-2 is absent, and the read is byte-identical to
    // the same read at that known-at.
    let (code, reported, _) = fa(Some(&book), &originally);
    assert_eq!(code, 0, "{reported}");
    assert_eq!(
        field(&reported, "known_at"),
        Some(certified_at.as_str()),
        "{reported}"
    );
    assert!(!reported.contains("15.00 USD"), "{reported}");
    let (code, at_certificate, _) = fa(
        Some(&book),
        &[
            "tb",
            "--period",
            march,
            "--as-known-at",
            &certified_at,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{at_certificate}");
    assert_eq!(reported, at_certificate);

    // The restated statements (rent-2 included), issued to the lender, are
    // the period's second issuance; the pin stays on the first.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "statement",
            "income-statement",
            "--for",
            march,
            "--certify",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let restated_oid = field(&out, "oid").unwrap_or_default().to_string();
    let restated_at = field(&out, "known_at").unwrap_or_default().to_string();
    assert_ne!(restated_at, certified_at);
    let mut lender = plan_args(&restated_oid);
    lender[5] = "lender".into();
    let (code, out, _) = run(&lender);
    assert_eq!(code, 0, "{out}");
    let planned = doc(&out);
    let second = planned.get("issuance").cloned().unwrap_or(Json::Null);
    assert_eq!(int(&second, "ordinal"), Some(2), "{out}");
    let plan2 = write(&dir, "issue2.plan", text(&planned, "bytes"));
    let digest = text(&planned, "proposal_digest").to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    let (code, out, _) = fa(
        Some(&book),
        &[
            "statement",
            "issue",
            "--plan",
            &plan2,
            "--approval",
            &approval,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = fa(Some(&book), &originally);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        field(&out, "known_at"),
        Some(certified_at.as_str()),
        "{out}"
    );
    let (code, out, _) = fa(
        Some(&book),
        &["statement", "issuances", "--for", march, "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let rows = arr(&listed, "issuances");
    assert_eq!(
        rows.iter()
            .map(|r| (int(r, "ordinal"), text(r, "issued_to"), int(r, "approvals")))
            .collect::<Vec<_>>(),
        [(Some(1), "auditor", Some(1)), (Some(2), "lender", Some(1))]
    );

    // AS ISSUED TO and AS REPORTED IN pin the coordinate the issued or
    // named certificate reported, on tb, statement and explain balance.
    let view = |args: &[&str], at: &str, rent: &str| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        assert_eq!(field(&out, "known_at"), Some(at), "{args:?}\n{out}");
        assert!(out.contains(rent), "{args:?}\n{out}");
        out
    };
    let restated_ref = format!("C:{restated_oid}");
    let issued_ref = format!("C:{issued_oid}");
    view(
        &[
            "tb",
            "--period",
            march,
            "--as-issued-to",
            "auditor",
            "--json",
        ],
        &certified_at,
        "10.00 USD",
    );
    let to_lender = view(
        &[
            "tb",
            "--period",
            march,
            "--as-issued-to",
            "lender",
            "--json",
        ],
        &restated_at,
        "15.00 USD",
    );
    let (code, at_restated, _) = fa(
        Some(&book),
        &[
            "tb",
            "--period",
            march,
            "--as-known-at",
            &restated_at,
            "--json",
        ],
    );
    assert_eq!(code, 0, "{at_restated}");
    assert_eq!(
        to_lender, at_restated,
        "byte-identical to the same known-at"
    );
    view(
        &[
            "statement",
            "income-statement",
            "--for",
            march,
            "--as-reported-in",
            &restated_ref,
            "--json",
        ],
        &restated_at,
        "15.00 USD",
    );
    view(
        &[
            "explain",
            "balance",
            "6000",
            "--period",
            march,
            "--as-reported-in",
            &issued_ref,
            "--json",
        ],
        &certified_at,
        "10.00 USD",
    );
    let tb_ref = format!("C:{tb_oid}");
    for (args, refusal) in [
        (
            vec!["tb", "--period", march, "--as-issued-to", "board", "--json"],
            "FA-REF-173",
        ),
        (
            vec![
                "tb",
                "--period",
                "FY2026-P04",
                "--as-reported-in",
                &issued_ref,
                "--json",
            ],
            "FA-REF-174",
        ),
        (
            vec![
                "tb",
                "--period",
                march,
                "--as-reported-in",
                &tb_ref,
                "--json",
            ],
            "FA-REF-174",
        ),
    ] {
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 3, "{args:?}\n{out}");
        assert_eq!(field(&out, "refusal_id"), Some(refusal), "{args:?}\n{out}");
    }
    for args in [
        vec![
            "tb",
            "--period",
            march,
            "--as-issued-to",
            "auditor",
            "--as-originally-reported",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--as-reported-in",
            &issued_ref,
            "--as-known-at",
            "HEAD",
            "--json",
        ],
        vec![
            "tb",
            "--period",
            march,
            "--as-issued-to",
            "shareholders",
            "--json",
        ],
        vec![
            "explain",
            "register",
            "6000",
            "--period",
            march,
            "--as-issued-to",
            "auditor",
            "--json",
        ],
        vec![
            "statement",
            "diff",
            "--definition",
            "income-statement",
            "--for",
            march,
            "--before",
            "1",
            "--as-reported-in",
            &issued_ref,
            "--json",
        ],
        vec![
            "statement",
            "issue",
            "--certificate",
            &issued_oid,
            "--issued-to",
            "auditor",
            "--as-issued-to",
            "auditor",
            "--dry-run",
            "--json",
        ],
    ] {
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
    }
    Ok(())
}

/// fa-waow (plan §15.3 Proofs): `fa verify book` runs every book-level
/// verify target over a posted book, each emitting its own event, then one
/// green `book_verification` naming each target's pass.
#[test]
fn verify_book_runs_every_verify_target() -> std::io::Result<()> {
    let dir = tmp("verify-book")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Verify Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &rent, "--evidence", &evidence, "--json"]);
    // Advance March's cache so the registers target checks stored cells; a
    // never-advanced cache is uninitialized lag and passes too (fa-0hs4.5,
    // verify_book_passes_unmaterialized_periods_and_names_only_drifting_ones).
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    let out = ok(&["verify", "book", "--json"]);
    for event in [
        "projections_verified",
        "periods_verified",
        "approvals_verified",
        "schedules_verified",
        "accumulator_verified",
        "open_items_verified",
        "availability_verified",
        "usage_verified",
        "fx_conversion_verified",
        "entities_verified",
        "registers_verified",
        "functional_registers_verified",
        "retention_verified",
        "search_verified",
        "replay_verified",
        "book_verification",
    ] {
        assert!(
            out.contains(&format!("\"event\":\"{event}\"")),
            "{event}: {out}"
        );
    }
    let verdict = doc(&out);
    assert_eq!(verdict.get("green"), Some(&Json::Bool(true)), "{out}");
    let targets = arr(&verdict, "targets");
    let mut expected: BTreeSet<_> = registry()
        .unwrap()
        .verb("verify")
        .unwrap()
        .subcommands
        .iter()
        .map(String::as_str)
        .filter(|name| !matches!(*name, "book" | "close" | "export"))
        .collect();
    expected.insert("functional-registers");
    let executed: BTreeSet<_> = targets.iter().map(|row| text(row, "target")).collect();
    assert_eq!(executed, expected, "{out}");
    assert_eq!(targets.len(), expected.len(), "duplicate check in {out}");
    assert!(
        targets.iter().all(|t| text(t, "verdict") == "pass"),
        "{out}"
    );
    let (code, out, _) = fa(
        Some(&book),
        &["verify", "book", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    Ok(())
}

/// fa-dgmi: `fa verify approvals`, and `fa verify book` with it, judge the
/// approvals recorded with ordinary entries. An adjusting entry the kernel
/// admitted into a closed month under an approval is green. The same entry
/// written into the store past the kernel, without one, fails with exit 8,
/// and the book before it still verifies.
#[test]
fn verify_book_judges_the_approvals_of_ordinary_entries() -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{label, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::VId;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp("verify-approvals")?;
    let book = dir.join("book");
    let book_id = Id128([73; 16]);
    let keys = BookKeys::for_development(73);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id,
            name: "Verify approvals".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(73),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let adjustment = write(
        &dir,
        "adjustment.json",
        r#"{"class":"Adjusting","effective_date":"2026-03-12","idempotency_key":"late-rent","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let review = dir.join("adjustment.review").display().to_string();
    let reviewed = doc(&ok(&[
        "post",
        "--intent",
        &adjustment,
        "--evidence",
        &evidence,
        "--review-out",
        &review,
        "--json",
    ]));
    let approval = doc(&ok(&[
        "approve",
        "--proposal",
        text(&reviewed, "proposal_digest"),
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]));
    let posted = doc(&ok(&[
        "post",
        "--review",
        &review,
        "--digest",
        text(&reviewed, "review_digest"),
        "--approval",
        text(&approval, "approval_vid"),
        "--grant",
        "post_closed",
        "--yes",
        "--json",
    ]));

    let lawful = doc(&ok(&["verify", "approvals", "--json"]));
    for (count, wanted) in [
        ("approvals_checked", 1),
        ("unsigned_approvals", 0),
        // `--as controller` acts under a capability built into the program.
        ("unissued_approvals", 1),
        ("preparer_unknown_entries", 0),
    ] {
        assert_eq!(int(&lawful, count), Some(wanted), "{count}: {lawful:?}");
    }
    assert!(arr(&lawful, "drift").is_empty(), "{lawful:?}");
    let before = int(&lawful, "known_at").unwrap().to_string();
    ok(&["verify", "book", "--json"]);

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([73; 32], DatabaseSecurityNamespaceId([74; 32]), [75; 32]),
        ))
        .unwrap();
    let genuine = VId(u128::from_str_radix(text(&posted, "vid"), 16).unwrap());
    let (entry, _) = fa_journal::post::read_entry(&db, genuine).unwrap().unwrap();
    let mut proposal = entry.proposal;
    proposal.idempotency_key = b"past-the-kernel".to_vec();
    let planted = fa_model::entry_vid(
        book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let unapproved = proposal.seal(Vec::new(), None).unwrap();
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        planted,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&unapproved).unwrap(),
    );
    runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
    drop(db);

    let (code, out, err) = fa(Some(&book), &["verify", "approvals", "--json"]);
    assert_eq!(code, 8, "{out}\n{err}");
    let error = doc(&out);
    assert_eq!(text(&error, "class"), "verification");
    assert!(text(&error, "cite").contains("FA-INV-10"), "{out}");
    let detail = error.get("detail").expect("what was checked");
    assert_eq!(int(detail, "approvals_checked"), Some(1), "{out}");
    let drift: Vec<_> = arr(detail, "drift")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    let finding = format!("Adjusting entry {:032x}, recorded at ", planted.0);
    assert!(
        drift.len() == 1
            && drift[0].starts_with(&finding)
            && drift[0].contains("requires 1 approval(s); 0 valid approval(s) supplied"),
        "{out}"
    );
    let (code, out, err) = fa(Some(&book), &["verify", "book", "--json"]);
    assert_eq!(code, 8, "{out}\n{err}");
    assert!(format!("{out}{err}").contains(&finding), "{out}\n{err}");
    let verdicts = out
        .lines()
        .find(|line| field(line, "event") == Some("book_verification"))
        .map(doc)
        .expect("every target ran");
    let verdict = |target: &str| {
        arr(&verdicts, "targets")
            .iter()
            .find(|row| text(row, "target") == target)
            .map(|row| text(row, "verdict").to_owned())
    };
    assert_eq!(verdict("approvals").as_deref(), Some("fail"), "{out}");
    assert_eq!(verdict("periods").as_deref(), Some("pass"), "{out}");
    ok(&["verify", "approvals", "--as-known-at", &before, "--json"]);
    Ok(())
}

/// fa-0hs4.5: a period whose register cache was never materialized has no
/// cache to disagree with the journal. `fa verify book` and `fa verify
/// registers` pass it as uninitialized lag (exit 0), naming the unread
/// entries and the command that initializes it. A materialized cell that
/// disagrees with the refold still fails with exit 8, and the failure names
/// only the period whose cells drifted.
#[test]
fn verify_book_passes_unmaterialized_periods_and_names_only_drifting_ones() -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{property, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp("verify-unmaterialized")?;
    let book = dir.join("book");
    let book_id = Id128([57; 16]);
    let keys = BookKeys::for_development(57);
    let handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id,
            name: "Unmaterialized registers".into(),
            base_unit: fa_money::UnitRegistry::embedded()
                .unwrap()
                .lookup("USD")
                .unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(57),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(handle);
    let run = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        eprintln!("fa {args:?} -> exit {code}\n{out}{err}");
        (code, out, err)
    };
    let ok = |args: &[&str]| {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        (out, err)
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let evidence = source_doc(&dir, &book);
    for (period, date, key) in [
        ("FY2026-P03", "2026-03-15", "march"),
        ("FY2026-P04", "2026-04-15", "april"),
    ] {
        ok(&["period", "open", period, "--json"]);
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1000","amount":"10.00 USD"}}]}}"#
            ),
        );
        ok(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ]);
    }

    // Neither period was ever materialized: both pass as uninitialized lag.
    let (out, err) = ok(&["verify", "book", "--json"]);
    let registers = out
        .lines()
        .find(|l| field(l, "event") == Some("registers_verified"))
        .expect("registers target ran");
    for period in ["FY2026-P03", "FY2026-P04"] {
        let row = arr(&doc(registers), "periods")
            .iter()
            .find(|p| text(p, "period") == period)
            .cloned()
            .unwrap_or_else(|| panic!("{period} verified: {registers}"));
        assert_eq!(text(&row, "cache_status"), "uninitialized", "{registers}");
        assert_eq!(row.get("green"), Some(&Json::Bool(true)), "{registers}");
        assert_eq!(row.get("stale"), Some(&Json::Bool(true)), "{registers}");
        assert!(int(&row, "lag_entries").unwrap() > 0, "{registers}");
        assert!(arr(&row, "drift").is_empty(), "{registers}");
        assert!(
            format!("{out}{err}").contains(&format!(
                "initialize it with fa registers advance --period {period} --json"
            )),
            "{out}{err}"
        );
    }
    let verdict = doc(out.lines().last().unwrap());
    assert_eq!(verdict.get("green"), Some(&Json::Bool(true)), "{out}");

    // An operator can require maintained caches without changing the normal
    // journal-integrity verdict. The whole-book driver must pass this switch
    // only to its register target and must still execute every other target.
    for args in [
        &[
            "verify",
            "registers",
            "--period",
            "FY2026-P03",
            "--require-materialized",
            "--json",
        ][..],
        &["verify", "book", "--require-materialized", "--json"][..],
    ] {
        let (code, out, err) = run(args);
        assert_eq!(code, 8, "args={args:?}\n{out}\n{err}");
        assert!(
            format!("{out}{err}").contains("register caches are uninitialized or stale in "),
            "{out}{err}"
        );
        if args[1] == "book" {
            let event = out
                .lines()
                .find(|l| field(l, "event") == Some("book_verification"))
                .expect("whole-book verification completed");
            for target in arr(&doc(event), "targets") {
                assert_eq!(
                    text(target, "verdict"),
                    if text(target, "target") == "registers" {
                        "fail"
                    } else {
                        "pass"
                    },
                    "{out}{err}"
                );
            }
            // The command it names to look closer runs as printed and finds
            // the same: these checks take the periods to check.
            let error = doc(out.lines().last().unwrap());
            let fix = text(&error, "fix");
            let command = "fa verify registers --fiscal-year 2026 --require-materialized --json";
            assert!(fix.ends_with(&format!(": {command}")), "{fix}");
            let words: Vec<&str> = command.split(' ').skip(1).collect();
            let (code, out, err) = run(&words);
            assert_eq!(code, 8, "{out}{err}");
            let finding = doc(out.lines().last().unwrap());
            let message = text(&finding, "message");
            assert!(
                message.contains("register caches are uninitialized or stale in ")
                    && message.contains("FY2026-P03"),
                "{out}{err}"
            );
        }
    }

    // Materialize March only, then damage one of its stored cells. April
    // stays uninitialized; the failure names March alone.
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    ok(&[
        "verify",
        "registers",
        "--period",
        "FY2026-P03",
        "--require-materialized",
        "--json",
    ]);
    let later = write(
        &dir,
        "later-april.json",
        r#"{"effective_date":"2026-04-16","idempotency_key":"later-april","legs":[{"side":"debit","account":"6000","amount":"2.00 USD"},{"side":"credit","account":"1000","amount":"2.00 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &later,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let (out, _) = ok(&["verify", "registers", "--period", "FY2026-P03", "--json"]);
    assert_eq!(
        arr(&doc(out.lines().last().unwrap()), "periods")[0].get("stale"),
        Some(&Json::Bool(true)),
        "{out}"
    );
    let (code, out, err) = run(&[
        "verify",
        "registers",
        "--period",
        "FY2026-P03",
        "--require-materialized",
        "--json",
    ]);
    assert_eq!(code, 8, "{out}{err}");
    assert!(
        format!("{out}{err}").contains("register caches are uninitialized or stale in FY2026-P03"),
        "{out}{err}"
    );
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    ok(&[
        "verify",
        "registers",
        "--period",
        "FY2026-P03",
        "--require-materialized",
        "--json",
    ]);
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([57; 32], DatabaseSecurityNamespaceId([58; 32]), [59; 32]),
        ))
        .unwrap();
    let key = fa_registers::CellKey {
        account: fa_model::account_vid(book_id, "1000"),
        unit_id: fa_money::UnitRegistry::embedded()
            .unwrap()
            .lookup("USD")
            .unwrap()
            .0,
        period: "FY2026-P03".into(),
    };
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        fa_registers::register_vid(book_id, &key),
        property::CREDITS_POSTED,
        Some(CanonicalScalar::bytes(2_999i128.to_le_bytes().to_vec()).unwrap()),
    );
    runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
    drop(db);
    for args in [
        &["verify", "registers", "--fiscal-year", "2026", "--json"][..],
        &["verify", "book", "--json"][..],
        &[
            "verify",
            "registers",
            "--fiscal-year",
            "2026",
            "--require-materialized",
            "--json",
        ][..],
        &["verify", "book", "--require-materialized", "--json"][..],
    ] {
        let (code, out, err) = run(args);
        assert_eq!(code, 8, "args={args:?}\n{out}\n{err}");
        let message = format!("{out}{err}");
        let failing = message
            .split("stored registers differ from the refold in ")
            .nth(1)
            .and_then(|rest| rest.split([';', '"']).next())
            .unwrap_or_else(|| panic!("names the drifting periods: {message}"));
        assert_eq!(failing.trim(), "FY2026-P03", "{message}");
    }
    ok(&[
        "registers",
        "materialize",
        "--fiscal-year",
        "2026",
        "--yes",
        "--json",
    ]);
    // Materializing an empty fold is deliberately a no-op. Advance also
    // initializes those periods' headers, so every period certifies a prefix.
    ok(&["registers", "advance", "--fiscal-year", "2026", "--json"]);
    ok(&["verify", "book", "--require-materialized", "--json"]);

    let absent = dir.join("invalid-target-book");
    for target in ["periods", "replay"] {
        let (code, out, err) = fa(
            Some(&absent),
            &["verify", target, "--require-materialized", "--json"],
        );
        assert_eq!(code, 2, "{out}{err}");
        assert!(
            format!("{out}{err}").contains(&format!(
                "--require-materialized is not a flag of `fa verify {target}`; it belongs to verify book|registers"
            )),
            "{out}{err}"
        );
        assert!(!absent.exists());
    }
    Ok(())
}

/// Cryptographic SoD and `fa doctor` book.keys agent-isolation warning (fa-z46b):
/// 1. One process typing two `--as` names cannot manufacture a second approver:
///    a name with no registered key, without its key or with another name's key
///    is refused FA-REF-205, and a second name can't register the first one's
///    key (FA-REF-204). Two distinct key files admit the dual-control Lock. That
///    shows two keys, not two people: this very process holds both.
/// 2. `fa doctor` under an Agent-profile token warns on `keys` when the invoking
///    Agent process can directly read `book.keys`, while Human embedded-owner
///    `fa doctor` on the same private book remains `ok`.
#[test]
fn as_flag_cannot_manufacture_second_approver() -> std::io::Result<()> {
    let dir = tmp("fa-z46b-sod")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };

    ok(&["book", "create", "--name", "Crypto SoD Co", "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P01", "--json"]);
    ok(&[
        "period",
        "close",
        "FY2026-P01",
        "--reason",
        "Scheduled",
        "--as",
        "controller",
        "--yes",
        "--json",
    ]);

    let controller_key = dir.join("controller.key").display().to_string();
    let reviewer_key = dir.join("reviewer.key").display().to_string();
    ok(&[
        "principal",
        "key",
        "new",
        "--out",
        &controller_key,
        "--json",
    ]);
    ok(&["principal", "key", "new", "--out", &reviewer_key, "--json"]);

    // Controller prepares a Lock plan for FY2026-P01.
    let plan = dir.join("lock.plan").display().to_string();
    let planned = ok(&[
        "period",
        "lock",
        "FY2026-P01",
        "--reason",
        "Scheduled",
        "--as",
        "controller",
        "--plan-out",
        &plan,
        "--json",
    ]);
    let lock_digest = field(&planned, "proposal_digest").expect("lock proposal_digest");

    // 1. Nobody has a key yet. The process that prepared the Lock types a
    //    second name: nothing is recorded, with or without a key file, and
    //    the refusal names the commands that register a key.
    let known_at = |step: &str| {
        let info = ok(&["book", "info", "--json"]);
        field(&info, "known_at").expect(step).to_owned()
    };
    let before = known_at("head before the unkeyed approvals");
    for who in ["reviewer", "shadow"] {
        for key in [None, Some(reviewer_key.as_str())] {
            let mut args = vec!["approve", "--proposal", lock_digest, "--as", who, "--json"];
            args.extend(key.into_iter().flat_map(|path| ["--sign-key", path]));
            let (code, out, err) = fa(Some(&book), &args);
            assert_eq!(code, 7, "{who}: {out}{err}");
            for named in [
                "FA-REF-205",
                "fa principal key new --out",
                "fa principal key add --sign-key",
            ] {
                assert!(out.contains(named), "{who}: expected {named}: {out}");
            }
        }
    }
    assert_eq!(known_at("head after the unkeyed approvals"), before);
    let (code, out, err) = fa(
        Some(&book),
        &[
            "period",
            "lock",
            "FY2026-P01",
            "--as",
            "controller",
            "--plan",
            &plan,
            "--yes",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}{err}");
    assert!(out.contains("FA-REF-012"), "{out}");

    // Register distinct keys for controller and reviewer.
    for (key, who) in [(&controller_key, "controller"), (&reviewer_key, "reviewer")] {
        ok(&[
            "principal",
            "key",
            "add",
            "--sign-key",
            key,
            "--as",
            who,
            "--json",
        ]);
    }

    // Passing `--as reviewer` without reviewer's key cannot approve (FA-REF-205).
    let (code, out, err) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            lock_digest,
            "--as",
            "reviewer",
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}{err}");
    assert!(out.contains("FA-REF-205"), "{out}");

    // 2. Passing `--as reviewer` with controller's key cannot approve (FA-REF-205).
    let (code, out, err) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            lock_digest,
            "--as",
            "reviewer",
            "--sign-key",
            &controller_key,
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}{err}");
    assert!(out.contains("FA-REF-205"), "{out}");

    // 3. A second name for controller's key is no second signer: `shadow`
    //    cannot register the key (FA-REF-204), so it cannot approve with it
    //    either (FA-REF-205).
    let before = known_at("head before the alias");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &controller_key,
            "--as",
            "shadow",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}{err}");
    assert!(out.contains("FA-REF-204"), "{out}");
    assert!(out.contains("another principal"), "{out}");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "approve",
            "--proposal",
            lock_digest,
            "--as",
            "shadow",
            "--sign-key",
            &controller_key,
            "--json",
        ],
    );
    assert_eq!(code, 7, "{out}{err}");
    assert!(out.contains("FA-REF-205"), "{out}");
    assert_eq!(known_at("head after the alias"), before);

    // 4. Positive: distinct verified key holder `reviewer` with `reviewer.key`
    //    admits controller's dual-control Lock!
    let rev_app = ok(&[
        "approve",
        "--proposal",
        lock_digest,
        "--as",
        "reviewer",
        "--sign-key",
        &reviewer_key,
        "--json",
    ]);
    let rev_vid = field(&rev_app, "approval_vid").expect("reviewer approval_vid");
    let locked = ok(&[
        "period",
        "lock",
        "FY2026-P01",
        "--as",
        "controller",
        "--plan",
        &plan,
        "--approval",
        rev_vid,
        "--yes",
        "--json",
    ]);
    assert_eq!(field(&locked, "to"), Some("Locked"), "{locked}");

    // 5. `fa doctor` warns when an Agent-profile process can directly read `book.keys`,
    //    while Human embedded-owner `fa doctor` remains `ok` with empty warnings.
    let human_doc = ok(&["doctor", "--json"]);
    assert!(
        doctor_checks(&human_doc).contains(&("keys".into(), "ok".into())),
        "{human_doc}"
    );
    assert!(human_doc.contains(r#""warnings":[]"#), "{human_doc}");

    let agent_tok = dir.join("agent-read.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "audit-bot",
        "--profile",
        "Agent",
        "--op",
        "read",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--out",
        &agent_tok,
        "--json",
    ]);
    let (code, agent_doc, err) = fa(Some(&book), &["--token", &agent_tok, "doctor", "--json"]);
    assert_eq!(code, 0, "{agent_doc}\n{err}");
    assert_eq!(field(&agent_doc, "healthy"), Some("true"), "{agent_doc}");
    assert!(
        doctor_checks(&agent_doc).contains(&("keys".into(), "warn".into())),
        "Agent process able to read book.keys must warn on keys: {agent_doc}"
    );
    assert!(
        agent_doc.contains("book.keys") && agent_doc.contains("--via fad"),
        "doctor warning must name book.keys and --via fad fix: {agent_doc}"
    );
    assert!(
        !agent_doc.contains(r#""warnings":[]"#),
        "doctor envelope warnings must include book.keys isolation warning: {agent_doc}"
    );

    Ok(())
}

#[test]
fn historical_control_closure_is_distinct_from_filtered_posting_rows() -> std::io::Result<()> {
    let dir = tmp("historical-control-closure")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\nstdout:\n{out}\nstderr:\n{err}");
        out
    };

    // 1. Fresh book: chart import and fiscal-year period creation commit as
    //    undated v2 Book-scoped controls before any posting period exists or opens.
    ok(&["book", "create", "--name", "Closure Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
            {"code":"7000","name":"Utilities","type":"Expense","unit":"USD"},
            {"code":"8000","name":"Supplies","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);

    // Control-only book: date-filtered trial balance and GL detail have zero
    // monetary rows (undated Book controls never turn into monetary rows), while
    // `fa verify book` passes green.
    let empty_tb = doc(&ok(&["tb", "--as-of", "2026-03-31", "--json"]));
    assert!(
        arr(&empty_tb, "rows").is_empty(),
        "control-only book must have zero monetary TB rows: {empty_tb:?}"
    );
    let empty_gl = doc(&ok(&[
        "gl",
        "detail",
        "--account",
        "6000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ]));
    assert!(
        arr(&empty_gl, "lines").is_empty(),
        "control-only book must have zero monetary GL lines: {empty_gl:?}"
    );
    ok(&["verify", "book", "--json"]);

    // 2. Open March, add evidence, and post two entries on distinct March dates.
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let post = |key: &str, date: &str, debit: &str, amount: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"1000","amount":"{amount}"}}]}}"#
            ),
        );
        ok(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ])
    };
    post("mar-10-rent", "2026-03-10", "6000", "100.00 USD");
    post("mar-20-util", "2026-03-20", "7000", "40.00 USD");

    let info_seq1 = robot_line(&ok(&["book", "info", "--json"]));
    let seq1 = info_seq1
        .get("coordinate")
        .and_then(|c| int(c, "known_at"))
        .expect("known_at at seq1")
        .to_string();

    // Certify a date-filtered TB at pinned known_at = seq1 (--as-of 2026-03-15):
    // Entry A (2026-03-10) is selected, Entry B (2026-03-20) is excluded, and
    // the undated ChartInstall/PeriodCreation Book controls remain in closure to
    // resolve accounts 1000 and 6000.
    let cert_tb_raw = ok(&[
        "tb",
        "--as-known-at",
        &seq1,
        "--as-of",
        "2026-03-15",
        "--certify",
        "--json",
    ]);
    let cert_tb_first = cert_tb_raw
        .lines()
        .next()
        .expect("certified TB must emit trial_balance event");
    let cert_tb_second = cert_tb_raw
        .lines()
        .nth(1)
        .expect("certified TB must emit report_certificate event");
    let cert_oid = text(&doc(cert_tb_second), "oid").to_string();
    assert!(
        !cert_oid.is_empty(),
        "certified TB must carry certificate OID"
    );
    let tb_at_seq1 = doc(cert_tb_first);
    let tb_codes_seq1: Vec<&str> = arr(&tb_at_seq1, "rows")
        .iter()
        .map(|row| text(row, "code"))
        .collect();
    assert_eq!(
        tb_codes_seq1,
        ["1000", "6000"],
        "date filter selects only 2026-03-10 posting rows while preserving undated chart closure: {tb_at_seq1:?}"
    );

    // Filtered GL detail at seq1 selects only the 2026-03-10 posting on 6000.
    let gl_at_seq1 = doc(&ok(&[
        "gl",
        "detail",
        "--as-known-at",
        &seq1,
        "--account",
        "6000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-15",
        "--json",
    ]));
    let gl_rows = arr(&gl_at_seq1, "lines");
    assert_eq!(
        gl_rows.len(),
        1,
        "only one monetary leg in [2026-03-01, 2026-03-15]: {gl_at_seq1:?}"
    );
    assert_eq!(text(&gl_rows[0], "effective_date"), "2026-03-10");

    // 3. Commit LATER Book-scoped controls, an earlier fiscal year, a later
    //    back-dated posting, and a period close AFTER seq1. Closing non-zero
    //    6000 is refused under plan §5.6 (FA-REF-002); closing zero-balance
    //    8000 commits a later ChartClose control after seq1.
    ok(&["period", "create", "--fiscal-year", "2025", "--json"]);
    let (close_6000_code, close_6000_out, _) = fa(
        Some(&book),
        &["chart", "close", "6000", "--on", "2026-03-25", "--json"],
    );
    assert_eq!(close_6000_code, 3, "{close_6000_out}");
    assert!(close_6000_out.contains("FA-REF-002"), "{close_6000_out}");
    ok(&["chart", "close", "8000", "--on", "2026-03-25", "--json"]);
    post("mar-12-rent-late", "2026-03-12", "6000", "55.00 USD");
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);

    // 4. Fixed known_at = seq1 answers and retained certificate replay are
    //    completely unaffected by the later controls, newly created earlier
    //    periods, later postings, and later period transitions.
    let tb_at_seq1_again = doc(&ok(&[
        "tb",
        "--as-known-at",
        &seq1,
        "--as-of",
        "2026-03-15",
        "--json",
    ]));
    assert_eq!(
        arr(&tb_at_seq1_again, "rows"),
        arr(&tb_at_seq1, "rows"),
        "later controls, earlier-year period creation, and transitions must not alter fixed known_at TB"
    );
    let replayed = ok(&["replay", &cert_oid, "--json"]);
    assert_eq!(
        arr(&doc(&replayed), "rows"),
        arr(&tb_at_seq1, "rows"),
        "retained certificate must replay identically after later controls and period close"
    );

    // 5. Ledger diff from sequence 1 through seq1 separates the two undated
    //    Book-scoped SchemaControls (`period: null`) from the Period-scoped
    //    PeriodControl (`FY2026-P03`) and the filtered monetary delta (100.00 USD).
    let diff = doc(&ok(&[
        "diff",
        "--from",
        "1",
        "--to",
        &seq1,
        "--as-of",
        "2026-03-15",
        "--json",
    ]));
    let diff_entries = arr(&diff, "entries");
    let schema_controls: Vec<&Json> = diff_entries
        .iter()
        .filter(|row| text(row, "class") == "SchemaControl")
        .collect();
    assert_eq!(
        schema_controls.len(),
        2,
        "chart install + FY2026 birth: {diff:?}"
    );
    assert!(
        schema_controls
            .iter()
            .all(|row| row.get("period") == Some(&Json::Null)),
        "undated Book-scoped SchemaControls must never acquire a posting period: {diff:?}"
    );
    let period_controls: Vec<&str> = diff_entries
        .iter()
        .filter(|row| text(row, "class") == "PeriodControl")
        .map(|row| text(row, "period"))
        .collect();
    assert_eq!(period_controls, ["FY2026-P03"]);
    let changes: Vec<(&str, &str)> = arr(&diff, "changes")
        .iter()
        .map(|row| (text(row, "code"), text(row, "delta")))
        .collect();
    assert_eq!(
        changes,
        [("1000", "-100.00 USD"), ("6000", "100.00 USD")],
        "date-filtered delta includes only 2026-03-10 posting at seq1: {diff:?}"
    );

    Ok(())
}

/// One customer account across two months: an invoice of 400.00 in February, 150.00 received
/// on it in March, and a second invoice of 60.00 in March.
fn receivables_book(name: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    let dir = tmp(name)?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Receivables Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P02", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let post = |key: &str, date: &str, legs: &str| -> String {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{legs}]}}"#),
        );
        let out = ok(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &evidence,
            "--json",
        ]);
        text(&doc(&out), "vid").to_string()
    };
    let invoice = post(
        "invoice-1",
        "2026-02-10",
        r#"{"side":"debit","account":"1200","amount":"400.00 USD"},{"side":"credit","account":"4000","amount":"400.00 USD"}"#,
    );
    post(
        "receipt-1",
        "2026-03-05",
        &format!(
            r#"{{"side":"debit","account":"1000","amount":"150.00 USD"}},{{"side":"credit","account":"1200","amount":"150.00 USD","settles":[{{"entry":"{invoice}","ordinal":0,"amount":"150.00 USD"}}]}}"#
        ),
    );
    post(
        "invoice-2",
        "2026-03-20",
        r#"{"side":"debit","account":"1200","amount":"60.00 USD"},{"side":"credit","account":"4000","amount":"60.00 USD"}"#,
    );
    Ok((dir, book, invoice))
}

/// The lines of a printed table with the padding between columns taken out.
fn table_lines(out: &str) -> Vec<String> {
    out.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn ledger_reports_print_rows_amounts_and_totals_without_json() -> std::io::Result<()> {
    let (dir, book, invoice) = receivables_book("ledger-tables")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let has = |lines: &[String], row: &str| {
        assert!(
            lines.iter().any(|line| line == row),
            "no `{row}` in {lines:#?}"
        );
    };
    let march = ["--from", "2026-03-01", "--to", "2026-03-31"];

    // Every leg of the robot's report is a row a person can read.
    let detail = [&["gl", "detail", "--account", "1200"][..], &march].concat();
    let printed = table_lines(&ok(&detail));
    has(&printed, "date recorded class reason debit credit balance");
    has(&printed, "1200 Accounts Receivable");
    has(&printed, "2026-03-01 opening 400.00 USD");
    let robot = doc(&ok(&[&detail[..], &["--json"]].concat()));
    let lines = arr(&robot, "lines");
    assert_eq!(lines.len(), 2);
    for line in lines {
        let recorded = int(line, "recorded_at").expect("recorded_at").to_string();
        let row: Vec<&str> = [
            text(line, "effective_date"),
            &recorded,
            text(line, "class"),
            text(line, "reason_code"),
            text(line, "debits"),
            text(line, "credits"),
            text(line, "running_balance"),
        ]
        .into_iter()
        .filter(|cell| !cell.is_empty() && *cell != "0.00 USD")
        .collect();
        has(&printed, &row.join(" "));
    }
    has(
        &printed,
        "2026-03-31 closing 60.00 USD 150.00 USD 310.00 USD",
    );

    // Opening to closing for each account, then over both of them.
    let roll = [&["roll-forward", "--account", "1000,1200"][..], &march].concat();
    let printed = table_lines(&ok(&roll));
    let from = |heading: &str| -> &[String] {
        let at = printed.iter().position(|line| line == heading);
        &printed[at.unwrap_or_else(|| panic!("no `{heading}` in {printed:#?}"))..]
    };
    let total = from("total of 2 accounts");
    assert_eq!(
        total,
        [
            "total of 2 accounts",
            "opening 2026-03-01 400.00 USD",
            "net change 60.00 USD",
            "closing 2026-03-31 460.00 USD",
        ]
    );
    let receivable = from("1200 Accounts Receivable");
    let receivable = &receivable[..receivable.len() - total.len()];
    assert_eq!(receivable[1], "opening 2026-03-01 400.00 USD");
    assert_eq!(
        receivable[receivable.len() - 2..],
        ["net change -90.00 USD", "closing 2026-03-31 310.00 USD"]
    );

    // Cash from opening to closing, with what came in and what went out.
    let policy = write(
        &dir,
        "cash.json",
        r#"{"name":"receipts","cash_accounts":["1000"],"account_rules":[{"account":"1200","activity":"operating"}]}"#,
    );
    let cash = ["cash-flow", "--account", "1000", "--policy", &policy];
    let printed = table_lines(&ok(&[&cash[..], &march].concat()));
    for row in [
        "cash accounts: 1000 Cash",
        "activity inflows outflows net",
        "opening 2026-03-01 0.00 USD",
        "operating 150.00 USD 0.00 USD 150.00 USD",
        "net change 150.00 USD",
        "closing 2026-03-31 150.00 USD",
    ] {
        has(&printed, row);
    }

    // What is still open, in the column of its age, and tied to the control account at the end.
    let aging = ["aging", "--account", "1200", "--as-of", "2026-03-31"];
    let out = ok(&aging);
    let printed = table_lines(&out);
    has(
        &printed,
        "entry leg date days side 0 1-30 31-60 61-90 over 90 open",
    );
    has(
        &printed,
        &format!("{invoice} 0 2026-02-10 49 debit 250.00 USD 250.00 USD"),
    );
    has(&printed, "total debit 60.00 USD 250.00 USD 310.00 USD");
    let line = |start: &str| {
        out.lines()
            .find(|line| line.trim_start().starts_with(start))
            .unwrap_or_else(|| panic!("no `{start}` in {out}"))
    };
    let ends = |line: &str, cell: &str| line.find(cell).map(|at| at + cell.len());
    assert_eq!(
        ends(line("entry"), "31-60"),
        ends(line(&invoice), "250.00 USD"),
        "49 days belong under 31-60: {out}"
    );
    let tie = "control 1200: balance 310.00 USD, open items 310.00 USD, difference 0.00 USD: ties";
    assert_eq!(printed.last().map(String::as_str), Some(tie));

    // No contract terms are recorded, so nothing is aged by due date, and nothing is hidden.
    let due = table_lines(&ok(&[&aging[..], &["--basis", "due-date"]].concat()));
    has(
        &due,
        &format!("{invoice} 0 1200 2026-02-10 debit no terms recorded 250.00 USD"),
    );
    has(&due, "total 1200 debit 310.00 USD");
    assert_eq!(due.last().map(String::as_str), Some(tie));

    // A reader held to an earlier record still gets the aging. Only the comparison, which
    // needs the whole book, is left out, and the last line says so.
    let head = robot_line(&ok(&["book", "info", "--json"]));
    let head = head
        .get("coordinate")
        .and_then(|c| int(c, "known_at"))
        .expect("known_at")
        .to_string();
    let token = dir.join("pinned.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "auditor-pinned",
        "--profile",
        "human",
        "--op",
        "read",
        "--known-at-most",
        &head,
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--json",
    ]);
    let pinned = ["--token", &token, "--as-known-at", &head];
    let printed = table_lines(&ok(&[&aging[..], &pinned].concat()));
    has(&printed, "total debit 60.00 USD 250.00 USD 310.00 USD");
    let last = printed.last().expect("a last line");
    assert!(last.starts_with("control balance not compared: "), "{last}");
    Ok(())
}

/// What a person reads without `--json`: accounts in order and by name, what changed, each step,
/// "no date" where there is none, and no heading over nothing (fa-cd41).
#[test]
fn human_reports_name_and_order_what_they_list() -> std::io::Result<()> {
    let (dir, book, invoice) = receivables_book("human-reports")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let head = || -> String {
        let line = robot_line(&ok(&["book", "info", "--json"]));
        line.get("coordinate")
            .and_then(|c| int(c, "known_at"))
            .expect("known_at")
            .to_string()
    };
    let evidence = source_doc(&dir, &book);
    let receipt = write(
        &dir,
        "receipt-2.json",
        &format!(
            r#"{{"idempotency_key":"receipt-2","effective_date":"2026-03-25","legs":[{{"side":"debit","account":"1000","amount":"250.00 USD"}},{{"side":"credit","account":"1200","amount":"250.00 USD","settles":[{{"entry":"{invoice}","ordinal":0,"amount":"250.00 USD"}}]}}]}}"#
        ),
    );
    ok(&["post", "--intent", &receipt, "--evidence", &evidence]);

    let trial = ok(&["tb", "--functional", "--period", "FY2026-P03"]);
    assert_eq!(
        table_lines(&trial)[1..],
        [
            "posted 1000 Cash debit 400.00 USD credit 0.00 USD net 400.00 USD",
            "posted 1200 Accounts Receivable debit 460.00 USD credit 400.00 USD net 60.00 USD",
            "posted 4000 Sales debit 0.00 USD credit 460.00 USD net -460.00 USD",
        ]
    );

    // The first invoice and both receipts are used up. Only the second invoice is open.
    let open = ["open-items", "--account", "1200"];
    let printed = ok(&open);
    assert_eq!(
        printed.lines().last(),
        Some("1 open item(s), 3 settled"),
        "{printed}"
    );
    let robot = doc(&ok(&[&open[..], &["--json"]].concat()));
    assert_eq!(int(&robot, "count"), Some(4));
    let second = arr(&robot, "items")
        .iter()
        .find(|item| text(item, "open") == "60.00 USD")
        .map(|item| text(item, "entry").to_string())
        .expect("the second invoice");

    let before = head();
    let diff = |from: &str, extra: &[&str]| {
        let args = [
            "statement",
            "diff",
            "--definition",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--before",
            from,
        ];
        ok(&[&args[..], extra].concat())
    };
    let same = diff(&before, &[]);
    assert_eq!(same.lines().count(), 1, "{same}");
    assert!(same.trim_end().ends_with("nothing changed"), "{same}");

    ok(&[
        "reverse",
        &second,
        "--reason",
        "WrongAmount",
        "--evidence",
        &evidence,
    ]);

    // Each amount that moved is a line, and no other.
    let printed = table_lines(&diff(&before, &[]));
    assert!(
        printed.iter().any(|line| line
            == "current to 2026-03-31 assets Assets: 460.00 USD -> 400.00 USD (change -60.00 USD)"),
        "{printed:#?}"
    );
    assert!(printed[0].ends_with(" · changed"), "{printed:#?}");
    let robot = doc(&diff(&before, &["--json"]));
    let moved = arr(&robot, "lines")
        .iter()
        .filter(|line| arr(line, "before") != arr(line, "after"))
        .count();
    assert_eq!(printed.len() - 1, moved, "{printed:#?}");

    // Every step of a correction, and what is left of it.
    let lineage = ["explain", "lineage", &second];
    let robot = doc(&ok(&[&lineage[..], &["--json"]].concat()));
    let steps = arr(&robot, "steps");
    assert_eq!(steps.len(), 2, "{steps:?}");
    let (original, reversal) = (&steps[0], &steps[1]);
    let recorded = |step: &Json| int(step, "recorded_at").expect("recorded_at");
    let printed = table_lines(&ok(&lineage));
    assert_eq!(
        printed[1..3],
        [
            format!(
                "{second} seq {} Original 2026-03-20 reversed",
                recorded(original)
            ),
            format!(
                "{} seq {} Reversal 2026-03-20 not reversed Reverses {second} (WrongAmount)",
                text(reversal, "entry"),
                recorded(reversal)
            ),
        ]
    );
    assert_eq!(
        printed[3..5],
        [
            "net 1200 Accounts Receivable: 0.00 USD",
            "net 4000 Sales: 0.00 USD",
        ]
    );

    // A chart import has no date. The JSON keeps the stored day zero.
    let ledger = ["diff", "--from", "1", "--period", "FY2026-P03"];
    let printed = ok(&ledger);
    assert!(!printed.contains("1970-01-01"), "{printed}");
    let printed = table_lines(&printed);
    assert!(
        printed
            .iter()
            .any(|line| line.ends_with("SchemaControl no date -")),
        "{printed:#?}"
    );
    let robot = doc(&ok(&[&ledger[..], &["--json"]].concat()));
    let undated = arr(&robot, "entries")
        .iter()
        .find(|entry| text(entry, "class") == "SchemaControl")
        .expect("the chart import");
    assert_eq!(text(undated, "effective_date"), "1970-01-01");
    // Nor does it belong to a period of 1970, in the text or the JSON.
    let diagram = dir.join("chart-import.md").display().to_string();
    let lineage = ["explain", "lineage", text(undated, "vid")];
    ok(&[&lineage[..], &["--render", "md", "--out", &diagram]].concat());
    let diagram = std::fs::read_to_string(&diagram)?;
    assert!(diagram.contains("no date"), "{diagram}");
    for printed in [
        ok(&["explain", "entry", text(undated, "vid")]),
        ok(&lineage),
        diagram,
    ] {
        assert!(!printed.contains("1970-"), "{printed}");
        assert!(!printed.contains("FY1970"), "{printed}");
    }
    let robot = ok(&["explain", "entry", text(undated, "vid"), "--json"]);
    assert_eq!(doc(&robot).get("period"), Some(&Json::Null), "{robot}");
    assert!(!robot.contains("FY1970"), "{robot}");

    let due = ok(&["close", "dry-run", "--period", "FY2026-P03"]);
    assert_eq!(
        due.trim_end(),
        format!(
            "No asset charges are due for FY2026-P03 at sequence {}.",
            head()
        )
    );
    Ok(())
}

/// Help prints as a command only what can be typed as one; what explains stands under "notes"
/// (fa-cd41). The search finds a word that only a usage line names.
#[test]
fn help_pages_print_only_commands_as_commands() {
    let reg = registry().unwrap();
    let mut notes = 0;
    for verb in &reg.verbs {
        let (code, help, err) = fa(None, &["help", &verb.name]);
        assert_eq!(code, 0, "{help}\n{err}");
        let section = |heading: &str| -> Vec<&str> {
            help.lines()
                .skip_while(|line| *line != heading)
                .skip(1)
                .take_while(|line| !line.is_empty())
                .map(str::trim_start)
                .collect()
        };
        let commands = section("usage");
        assert!(!commands.is_empty(), "{help}");
        for line in &commands {
            let words: Vec<String> = line
                .split_whitespace()
                .take(3)
                .map(|word| word.split('|').next().unwrap_or(word).to_string())
                .collect();
            assert_eq!(words[0], "fa", "{line}");
            let words = reg.expand_alias(&words[1..]);
            assert_eq!(words[0], verb.name, "{line}");
            if !verb.subcommands.is_empty() {
                assert!(
                    words
                        .get(1)
                        .is_some_and(|sub| verb.subcommands.contains(sub)),
                    "{}: {line}",
                    verb.name
                );
            }
        }
        let explained = section("notes");
        assert_eq!(commands.len() + explained.len(), verb.usage.len(), "{help}");
        assert!(
            explained.iter().all(|line| !line.starts_with("fa ")),
            "{help}"
        );
        notes += explained.len();
    }
    assert!(notes > 0, "no verb has a note, so nothing was told apart");

    let (code, out, _) = fa(None, &["robot-docs", "commands", "manual", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("document: has subcommand attest manual"),
        "{out}"
    );
    let found = robot_line(&out);
    let command = arr(&found, "next_actions")
        .iter()
        .map(|action| text(action, "command"))
        .find(|command| command.starts_with("fa help document"))
        .expect("the help page of the verb that takes the word");
    let words: Vec<&str> = command.split_whitespace().skip(1).collect();
    let (code, out, _) = fa(None, &words);
    assert_eq!(code, 0, "{command}\n{out}");
    assert!(out.contains("fa document attest manual"), "{out}");

    // Two subcommands of one verb take the same word.
    let (code, out, _) = fa(None, &["robot-docs", "commands", "create", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("schedule: has subcommand recurring create, asset create"),
        "{out}"
    );
    assert!(out.contains("fa help schedule --json"), "{out}");
}

#[test]
fn report_usage_errors_name_the_typed_command_and_only_its_flags() -> std::io::Result<()> {
    for (typed, own, others) in [
        (
            "roll-forward",
            &["--account", "--period", "--from", "--certify"][..],
            &["--bucket", "--relieve", "--policy", "--as-of"][..],
        ),
        (
            "cash-flow",
            &["--policy", "--policy-name", "--indirect", "--period"],
            &["--bucket", "--relieve", "--as-of"],
        ),
        (
            "aging",
            &["--as-of", "--bucket", "--reconcile"],
            &["--relieve", "--policy", "--label"],
        ),
        (
            "gl detail",
            &["--account", "--period"],
            &["--bucket", "--relieve", "--policy"],
        ),
        (
            "gl",
            &["--account", "--period"],
            &["--bucket", "--relieve", "--policy"],
        ),
    ] {
        // `--for` selects a statement's period; no ledger report takes it.
        let mut args: Vec<&str> = typed.split(' ').collect();
        args.extend(["--for", "FY2026-P03", "--json"]);
        let (code, out, err) = fa(None, &args);
        assert_eq!(code, 2, "{typed}\n{out}\n{err}");
        let refused = doc(&out);
        assert_eq!(
            text(&refused, "message"),
            format!("--for is not a flag of `fa {typed}`")
        );
        let fix = text(&refused, "fix");
        let listed = fix
            .strip_prefix(&format!("flags of `fa {typed}`: "))
            .and_then(|fix| fix.strip_suffix(&format!("; see `fa {typed} --help`")))
            .unwrap_or_else(|| panic!("{fix}"));
        let listed: Vec<&str> = listed.split(", ").collect();
        for flag in own {
            assert!(listed.contains(flag), "{typed} takes {flag}: {fix}");
        }
        for flag in others {
            assert!(!listed.contains(flag), "{typed} has no {flag}: {fix}");
        }
    }

    // A missing account is answered in the typed words as well.
    let (_, book, _) = receivables_book("typed-usage")?;
    for (typed, example) in [
        (&["roll-forward"][..], "fa roll-forward --account "),
        (&["gl", "roll-forward"], "fa gl roll-forward --account "),
    ] {
        let args = [typed, &["--period", "FY2026-P03", "--json"]].concat();
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{out}");
        assert!(text(&doc(&out), "fix").starts_with(example), "{out}");
    }
    Ok(())
}

#[test]
fn every_from_to_report_accepts_a_period_code() -> std::io::Result<()> {
    let (dir, book, _) = receivables_book("period-reports")?;
    let policy = write(
        &dir,
        "cash.json",
        r#"{"name":"receipts","cash_accounts":["1000"],"account_rules":[{"account":"1200","activity":"operating"}]}"#,
    );
    let march = ["--from", "2026-03-01", "--to", "2026-03-31"];
    // The equity report spells it as every other statement does.
    for (report, period) in [
        (&["gl", "detail", "--account", "1200"][..], "--period"),
        (&["roll-forward", "--account", "1000,1200"], "--period"),
        (
            &["cash-flow", "--account", "1000", "--policy", &policy],
            "--period",
        ),
        (&["statement", "equity-roll-forward"], "--for"),
    ] {
        for form in [&["--json"][..], &[]] {
            let run = |dates: &[&str]| -> String {
                let args = [report, dates, form].concat();
                let (code, out, err) = fa(Some(&book), &args);
                assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
                out
            };
            assert_eq!(run(&[period, "FY2026-P03"]), run(&march), "{report:?}");
        }
        let run = |dates: &[&str]| fa(Some(&book), &[report, dates, &["--json"]].concat());
        let (code, out, _) = run(&[period, "FY2031-P03"]);
        assert_eq!(code, 7, "{report:?}\n{out}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-021"), "{out}");
        for dates in [
            &[
                period,
                "FY2026-P03",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
            ][..],
            &[period, "FY2026-P03", "--to", "2026-03-31"],
            &[period, "FY2026-P02", period, "FY2026-P03"],
            &["--from", "2026-03-01"],
        ] {
            let (code, out, _) = run(dates);
            assert_eq!(code, 2, "{report:?} {dates:?}\n{out}");
        }
    }
    Ok(())
}

/// fa-pvt7 (plan §5.2, §5.7): an invoice of 1,000.00 EUR carried at 1,050.00 USD and paid
/// with 1,100.00 USD posts the plan's six legs, and reversing the receipt opens the whole
/// item at that carrying value again. Cash that misses the retained Settlement rate is
/// refused with the gap and the open amount until a declared difference names its kind.
#[test]
fn receipt_difference_requires_kind() -> std::io::Result<()> {
    let dir = tmp("receipt-difference")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, Json) {
        let (code, out, _) = fa(Some(&book), &[args, &["--json"]].concat());
        (code, doc(&out))
    };
    let ok = |args: &[&str]| -> Json {
        let (code, data) = run(args);
        assert_eq!(code, 0, "{args:?}\n{}", data.render());
        data
    };
    ok(&["book", "create", "--name", "Euro Sales Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"EUR"},
            {"code":"3900","name":"FX Conversion","type":"Equity","unit":"any-currency"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"EUR"},
            {"code":"4900","name":"Realized FX Gain","type":"Revenue","unit":"USD"},
            {"code":"6100","name":"Bank Charges","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let customer = write(
        &dir,
        "customer.json",
        r#"{"code":"CUST","kind":"Customer","name":"Euro Customer"}"#,
    );
    ok(&["party", "add", &customer]);
    let evidence = source_doc(&dir, &book);
    let rate = |purpose: &str, date: &str, num: &str, den: &str| -> String {
        let path = write(
            &dir,
            &format!("{purpose}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"{den}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1772712000000000000,"purpose":"{purpose}","source":"uploaded fixture rate"}}"#
            ),
        );
        let added = ok(&["fx", "rate", "add", "--from-json", &path]);
        format!("D:{}", text(&added, "oid"))
    };
    let spot = rate("spot_close", "2026-03-05", "21", "20");
    let settlement = rate("settlement", "2026-03-06", "11", "10");
    let invoiced = ok(&[
        "invoice",
        "--party",
        "CUST",
        "--number",
        "T-1",
        "--date",
        "2026-03-05",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        r#"amount="1000.00 EUR""#,
        "--fx-rate",
        &spot,
        "--evidence",
        &evidence,
    ]);
    let invoice = text(&invoiced, "vid").to_string();
    let receipt = |number: &str, applied: &str, cash: &str, more: &[&str]| -> (i32, Json) {
        let applies = format!("{invoice}:0={applied}");
        let args = [
            "receipt",
            "--party",
            "CUST",
            "--number",
            number,
            "--date",
            "2026-03-06",
            "--cash",
            "1000",
            "--receivable",
            "1200",
            "--amount",
            cash,
            "--applies",
            applies.as_str(),
            "--fx-rate",
            settlement.as_str(),
            "--conversion",
            "3900",
            "--realized-fx",
            "4900",
            "--evidence",
            evidence.as_str(),
        ];
        run(&[&args[..], more].concat())
    };
    // The reviewed plan and the entry it becomes, leg by leg in order.
    let post = |number: &str, applied: &str, cash: &str, more: &[&str], legs: &[&str]| -> String {
        let (code, plan) = receipt(number, applied, cash, &[more, &["--dry-run"]].concat());
        assert_eq!(code, 0, "{}", plan.render());
        let valued = plan
            .get("valuation")
            .map(|valuation| arr(valuation, "legs"))
            .unwrap_or_default();
        let planned = arr(&plan, "legs");
        assert_eq!(planned.len(), valued.len(), "{}", plan.render());
        let shown = |leg: &Json, account: &str, base: &Json| {
            format!(
                "{} {account} {} = {}",
                text(leg, "side"),
                text(leg, "amount"),
                text(base, "base_amount")
            )
        };
        let reviewed: Vec<String> = planned
            .iter()
            .zip(valued)
            .map(|(leg, base)| shown(leg, text(leg, "account"), base))
            .collect();
        assert_eq!(reviewed, legs);
        let (code, posted) = receipt(number, applied, cash, more);
        assert_eq!(code, 0, "{}", posted.render());
        let vid = text(&posted, "vid").to_string();
        let entry = ok(&["entry", "show", &vid]);
        let recorded: Vec<String> = arr(&entry, "legs")
            .iter()
            .zip(planned)
            .map(|(leg, reviewed)| {
                assert_eq!(text(leg, "account"), text(reviewed, "account_vid"));
                shown(leg, text(reviewed, "account"), leg)
            })
            .collect();
        assert_eq!(recorded, legs);
        vid
    };
    let functional = |expected: &[(&str, &str)]| {
        let report = ok(&["tb", "--functional", "--as-of", "2026-03-31"]);
        for (account, net) in expected {
            let row = arr(&report, "rows")
                .iter()
                .find(|row| text(row, "account") == *account);
            assert_eq!(
                row.map(|row| text(row, "net")),
                Some(*net),
                "{account}: {}",
                report.render()
            );
        }
    };
    let open = || -> String {
        let report = ok(&["open-items", "--account", "1200"]);
        arr(&report, "items")
            .iter()
            .find(|item| text(item, "entry") == invoice)
            .map_or_else(String::new, |item| text(item, "open").to_string())
    };

    let paid = post(
        "R-1",
        "1000.00 EUR",
        "1100.00 USD",
        &[],
        &[
            "credit 1200 1000.00 EUR = 1050.00 USD",
            "debit 3900 1000.00 EUR = 1050.00 USD",
            "debit 1000 1100.00 USD = 1100.00 USD",
            "credit 3900 1100.00 USD = 1100.00 USD",
            "credit 4900 50.00 USD = 50.00 USD",
            "debit 3900 50.00 USD = 50.00 USD",
        ],
    );
    functional(&[
        ("1200", "0.00 USD"),
        ("3900", "0.00 USD"),
        ("4900", "-50.00 USD"),
    ]);
    ok(&[
        "reverse",
        &paid,
        "--reason",
        "WrongAmount",
        "--evidence",
        &evidence,
    ]);
    assert_eq!(open(), "1000.00 EUR");
    functional(&[
        ("1000", "0.00 USD"),
        ("1200", "1050.00 USD"),
        ("3900", "0.00 USD"),
        ("4900", "0.00 USD"),
    ]);

    // A partial receipt first, so what is open differs from what was invoiced.
    post(
        "R-2",
        "400.00 EUR",
        "440.00 USD",
        &[],
        &[
            "credit 1200 400.00 EUR = 420.00 USD",
            "debit 3900 400.00 EUR = 420.00 USD",
            "debit 1000 440.00 USD = 440.00 USD",
            "credit 3900 440.00 USD = 440.00 USD",
            "credit 4900 20.00 USD = 20.00 USD",
            "debit 3900 20.00 USD = 20.00 USD",
        ],
    );
    assert_eq!(open(), "600.00 EUR");
    let head = || int(&ok(&["verify", "open-items"]), "known_at");
    let before = head();
    for (applied, cash, difference, exit, said, advised) in [
        (
            "600.00 EUR",
            "655.00 USD",
            None,
            3,
            &[
                "600.00 EUR at the retained Settlement rate is 660.00 USD",
                "the cash is 655.00 USD",
                "the difference of 5.00 USD is unexplained",
                "600.00 EUR is open on this item",
            ][..],
            &[
                "--difference 'kind=<Discount|Writeoff|BankCharge> account=<code>",
                r#"amount="5.00 USD""#,
            ][..],
        ),
        (
            "600.00 EUR",
            "655.00 USD",
            Some(r#"kind=BankCharge account=6100 amount="4.00 USD""#),
            3,
            &[
                "the cash of 655.00 USD with its declared differences comes to 659.00 USD",
                "the difference of 1.00 USD is unexplained",
            ],
            &[r#"amount="1.00 USD""#],
        ),
        (
            "600.00 EUR",
            "661.00 USD",
            None,
            3,
            &["the difference of 1.00 USD is unexplained"],
            &["1.00 USD beyond this item is a receipt of its own"],
        ),
        (
            "1000.00 EUR",
            "1100.00 USD",
            None,
            3,
            &["1000.00 EUR is applied", "only 600.00 EUR is open"],
            &["apply at most 600.00 EUR"],
        ),
        (
            "600.00 EUR",
            "655.00 USD",
            Some(r#"account=6100 amount="5.00 USD""#),
            2,
            &["kind is required"],
            &[
                "--difference 'kind=Discount account=<code>",
                "kind is Discount, Writeoff or BankCharge",
            ],
        ),
        (
            "600.00 EUR",
            "655.00 USD",
            Some(r#"kind=RealizedFx account=6100 amount="5.00 USD""#),
            2,
            &["RealizedFx must be derived"],
            &["--realized-fx"],
        ),
    ] {
        let more = difference.map_or_else(Vec::new, |declared| vec!["--difference", declared]);
        let (code, refused) = receipt("R-3", applied, cash, &more);
        let printed = refused.render();
        assert_eq!(code, exit, "{printed}");
        for part in said {
            assert!(
                text(&refused, "message").contains(part),
                "{part}: {printed}"
            );
        }
        for part in advised {
            assert!(text(&refused, "fix").contains(part), "{part}: {printed}");
        }
        if exit == 3 {
            assert_eq!(text(&refused, "refusal_id"), "FA-REF-071", "{printed}");
            let place = refused
                .get("refusal")
                .and_then(|refusal| refusal.get("where"))
                .cloned()
                .unwrap_or(Json::Null);
            assert_eq!(text(&place, "entry"), invoice, "{printed}");
            assert_eq!(text(&place, "open"), "600.00 EUR", "{printed}");
        }
    }
    assert_eq!(head(), before, "a refusal records nothing");

    post(
        "R-3",
        "600.00 EUR",
        "655.00 USD",
        &[
            "--difference",
            r#"kind=BankCharge account=6100 amount="5.00 USD""#,
        ],
        &[
            "credit 1200 600.00 EUR = 630.00 USD",
            "debit 3900 600.00 EUR = 630.00 USD",
            "debit 1000 655.00 USD = 655.00 USD",
            "credit 3900 655.00 USD = 655.00 USD",
            "credit 4900 30.00 USD = 30.00 USD",
            "debit 3900 30.00 USD = 30.00 USD",
            "debit 6100 5.00 USD = 5.00 USD",
            "credit 3900 5.00 USD = 5.00 USD",
        ],
    );
    functional(&[
        ("1000", "1095.00 USD"),
        ("1200", "0.00 USD"),
        ("3900", "0.00 USD"),
        ("4900", "-50.00 USD"),
        ("6100", "5.00 USD"),
    ]);
    let valued = ok(&["verify", "fx-conversion"]);
    // The invoice, three receipts and one reversal.
    assert_eq!(int(&valued, "valued_entries"), Some(5));
    assert!(arr(&valued, "drift").is_empty(), "{}", valued.render());
    let items = ok(&["verify", "open-items"]);
    assert!(arr(&items, "drift").is_empty(), "{}", items.render());
    Ok(())
}
