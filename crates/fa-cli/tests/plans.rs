//! Portable posting plans through separate real CLI processes (fa-we7).
//! The observations use reopened books, not the preparer's staged view.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json};

#[path = "plans/correction_drafts.rs"]
mod correction_drafts;
#[path = "plans/correction_reviews.rs"]
mod correction_reviews;
#[path = "cli_support/signing_key.rs"]
mod signing_key;

use signing_key::signing_key;

fn run(book: &Path, args: &[&str], input: Option<&[u8]>) -> (i32, Json) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run fa");
    if let Some(input) = input {
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input)
            .expect("write plan input");
    }
    let result = child.wait_with_output().expect("wait for fa");
    let code = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(result.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&result.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}\n{stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .unwrap_or_else(|e| panic!("args={args:?}: {e}\n{stdout}\n{stderr}"));
    let line = json::parse(lines[0]).expect("one robot line");
    assert_eq!(
        text(&line, "event") == "error",
        code != 0,
        "{stdout}\n{stderr}"
    );
    (code, line)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, line) = run(book, args, None);
    assert_eq!(code, 0, "args={args:?}: {}", line.render());
    line
}

fn commit_bound(authority: &LaunchAuthority, plan: &str) -> (u8, Json) {
    let argv = ["commit", "--plan", "-", "--json"].map(str::to_string);
    let (code, out) = fa_with_authority(
        &argv,
        Files {
            cwd: None,
            stdin: Stdin::Forwarded(plan.as_bytes().to_vec()),
        },
        authority,
        true,
    );
    let lines: Vec<_> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{out:?}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("{error}\n{out:?}"));
    let line = json::parse(lines[0]).expect("bound robot line");
    assert_eq!(line.get("authority"), Some(&authority.envelope_json()));
    (code, line)
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .expect(key)
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    get(value, key).as_str().expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match get(value, key) {
        Json::Int(value) => *value,
        value => panic!("{key} must be an integer: {value:?}"),
    }
}

fn head(book: &Path) -> i128 {
    integer(get(&ok(book, &["book", "info"]), "coordinate"), "known_at")
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write retained fixture");
    path.display().to_string()
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        Self::with_chart(
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        )
    }

    fn with_chart(accounts: &str) -> Self {
        Self::with_book(accounts, &[])
    }

    fn with_book(accounts: &str, options: &[&str]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("fa-plans-cli-{}-{n}", std::process::id()));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create {}: {error}", dir.display()),
            }
        };
        let book = dir.join("book");
        ok(
            &book,
            &[&["book", "create", "--name", "Plans Co"], options].concat(),
        );
        let chart = write(&dir, "chart.json", accounts);
        ok(&book, &["chart", "import", &chart]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P03"]);
        let source = write(
            &dir,
            "receipt.txt",
            "Receipt for exact posting-plan fixture.",
        );
        let document = ok(
            &book,
            &[
                "document",
                "add",
                &source,
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        );
        Self {
            dir,
            book,
            evidence: text(&document, "oid").to_string(),
        }
    }

    fn intent(&self, key: &str, amount: &str) -> String {
        write(
            &self.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","description":"Retain this randomized seal","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        )
    }

    fn plan(&self, intent: &str) -> Json {
        ok(
            &self.book,
            &[
                "post",
                "--intent",
                intent,
                "--evidence",
                &self.evidence,
                "--dry-run",
            ],
        )
    }
}

#[test]
fn large_post_and_replacement_plans_commit_atomically_and_retry_after_reopen() {
    let f = Fixture::new();
    let legs = |amount: &str| {
        (0..40)
        .map(|i| {
            let (side, account) = if i % 2 == 0 {
                ("debit", "1000")
            } else {
                ("credit", "4000")
            };
            format!(
                r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","memo":"{}"}}"#,
                "supporting detail ".repeat(8),
            )
        })
        .collect::<Vec<_>>()
        .join(",")
    };
    let intent = write(
        &f.dir,
        "large.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"large-plan","legs":[{legs}]}}"#,
            legs = legs("1.00"),
        ),
    );
    let output = f.dir.join("large.plan");
    let before = head(&f.book);
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &output.display().to_string(),
        ],
    );
    let bytes = std::fs::read(&output).unwrap();
    assert!(bytes.len() > 16_384, "must cross the old native row limit");
    let plan = fa::PostPlan::decode(&bytes).unwrap();
    assert_eq!(plan.proposal().legs.len(), 40);
    assert_eq!(head(&f.book), before);
    let committed = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(
        head(&f.book),
        before + 1,
        "root, fragments and entry are atomic"
    );
    let retry = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(head(&f.book), before + 1);
    let correction = f.dir.join("large-correction.plan");
    let replacement = write(
        &f.dir,
        "large-replacement.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"large-replacement","legs":[{legs}]}}"#,
            legs = legs("2.00"),
        ),
    );
    ok(
        &f.book,
        &[
            "reverse",
            text(&committed, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &replacement,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &correction.display().to_string(),
        ],
    );
    let bytes = std::fs::read(&correction).unwrap();
    assert!(bytes.len() > 16_384);
    let correction_head = head(&f.book);
    assert_eq!(
        correction_head,
        before + 1,
        "correction planning cannot publish"
    );
    ok(
        &f.book,
        &["commit", "--plan", &correction.display().to_string()],
    );
    assert_eq!(head(&f.book), correction_head + 1);
    let retry = ok(
        &f.book,
        &["commit", "--plan", &correction.display().to_string()],
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(head(&f.book), correction_head + 1);
    ok(&f.book, &["verify", "projections"]);
}

#[test]
fn binary_replacement_plan_survives_reopen_and_commits_both_reviewed_members() {
    let f = Fixture::new();
    let original = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("correction-original", "10.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let replacement = f.intent("corrected-sale", "12.34");
    let output = f.dir.join("correction.plan");
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &replacement,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &output.display().to_string(),
        ],
    );
    assert_eq!(text(&planned, "event"), "replacement_plan");
    assert_eq!(text(&planned, "intent_kind"), "Replace");
    assert_eq!(text(&planned, "scope"), "same-snapshot-replacement");
    assert_eq!(text(&planned, "target"), text(&original, "vid"));
    assert_eq!(integer(&planned, "snapshot_seq"), before);
    assert_eq!(head(&f.book), before);
    let members = get(&planned, "members").as_arr().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(text(&members[0], "class"), "Reversal");
    assert_eq!(text(&members[1], "class"), "Replacement");
    let bytes = std::fs::read(&output).unwrap();
    let plan = fa::ReplacementPlan::decode(&bytes).unwrap();
    assert_eq!(plan.reversal().proposal().legs[0].amount.mantissa, 1000);
    assert_eq!(plan.replacement().proposal().legs[0].amount.mantissa, 1234);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let committed = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(text(&committed, "event"), "replacement_plan_committed");
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    for field in ["plan_digest", "certificate_digest"] {
        assert_eq!(text(&planned, field), text(&committed, field));
    }
    for (field, member) in [("reversal", &members[0]), ("replacement", &members[1])] {
        let entry = ok(&f.book, &["entry", "show", text(&committed, field)]);
        assert_eq!(
            text(&entry, "proposal_digest"),
            text(member, "proposal_digest")
        );
        assert_eq!(text(&entry, "entry_digest"), text(member, "entry_digest"));
        assert_eq!(
            integer(&entry, "recorded_at"),
            integer(&committed, "recorded_at")
        );
    }
    let committed_head = head(&f.book);
    assert_eq!(committed_head, before + 1);
    // Retry through a different transport and another process returns the
    // same two immutable identities without resealing either description.
    let (code, retry) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", retry.render());
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    for field in [
        "reversal",
        "replacement",
        "reversal_digest",
        "replacement_digest",
        "plan_digest",
        "certificate_digest",
    ] {
        assert_eq!(text(&retry, field), text(&committed, field));
    }
    assert_eq!(
        integer(&retry, "recorded_at"),
        integer(&committed, "recorded_at")
    );
    assert_eq!(get(&retry, "reversal_period"), &Json::Null);
    assert_eq!(get(&retry, "replacement_period"), &Json::Null);
    assert_eq!(head(&f.book), committed_head);
}

#[test]
fn replacement_plan_rejects_changed_authority_stale_basis_and_invalid_second_member() {
    let f = Fixture::new();
    let original = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("pair-errors-original", "10.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let corrected = f.intent("pair-errors-corrected", "12.00");
    let planned = ok(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &corrected,
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
    );
    let before = head(&f.book);
    let encoded = text(&planned, "bytes").as_bytes();
    let (code, error) = run(
        &f.book,
        &["commit", "--plan", "-", "--as", "99"],
        Some(encoded),
    );
    assert_eq!(code, 7, "{}", error.render());
    assert_eq!(head(&f.book), before);
    let unbalanced = write(
        &f.dir,
        "pair-unbalanced.json",
        r#"{"legs":[{"side":"debit","account":"1000","amount":"12.00 USD"},{"side":"credit","account":"4000","amount":"11.99 USD"}]}"#,
    );
    let refused_output = f.dir.join("refused-correction.plan");
    let (code, error) = run(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &unbalanced,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &refused_output.display().to_string(),
        ],
        None,
    );
    assert_eq!(code, 3, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-001");
    assert!(!refused_output.exists());
    assert_eq!(head(&f.book), before);
    // A second legitimate transaction makes the accounting basis stale;
    // committing the older pair cannot leave its reversal behind.
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("pair-errors-later", "1.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let advanced = head(&f.book);
    let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(encoded));
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), advanced);
    let fresh = ok(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &corrected,
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
    );
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&fresh, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(text(&committed, "event"), "replacement_plan_committed");
    assert_eq!(head(&f.book), advanced + 1);
}

#[test]
fn binary_plan_survives_reopen_preserves_seals_and_exact_retries() {
    let f = Fixture::new();
    let intent = f.intent("sale", "12.34");
    let output = f.dir.join("sale.plan");
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &output.display().to_string(),
        ],
    );
    assert_eq!(text(&planned, "event"), "plan");
    assert_eq!(text(&planned, "scope"), "same-snapshot-post");
    assert_eq!(text(&planned, "authority"), "embedded-owner");
    assert_eq!(get(&planned, "certificate"), &Json::Null);
    assert_eq!(integer(&planned, "snapshot_seq"), before);
    assert_eq!(
        head(&f.book),
        before,
        "planning must not publish metadata or journal data"
    );
    let bytes = std::fs::read(&output).expect("saved binary plan");
    let plan = fa::PostPlan::decode(&bytes).expect("canonical portable plan");
    assert_eq!(plan.proposal().effective_date.render(), "2026-03-10");
    assert_eq!(plan.proposal().legs[0].amount.mantissa, 1234);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let committed = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    for field in ["plan_digest", "certificate_digest"] {
        assert_eq!(text(&committed, field), text(&planned, field));
    }
    let entry = ok(&f.book, &["entry", "show", text(&committed, "vid")]);
    // The digest binds the exact randomized sealed description and every
    // proposal field. A newly sealed equivalent plaintext would differ.
    assert_eq!(
        text(&entry, "proposal_digest"),
        text(&planned, "proposal_digest")
    );
    let committed_head = head(&f.book);
    assert!(committed_head > before);
    let retry = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(get(&retry, "period"), &Json::Null);
    for field in ["vid", "entry_digest", "plan_digest", "certificate_digest"] {
        assert_eq!(text(&retry, field), text(&committed, field));
    }
    assert_eq!(
        integer(&retry, "recorded_at"),
        integer(&committed, "recorded_at")
    );
    assert_eq!(head(&f.book), committed_head);
    let ordinary_retry = ok(
        &f.book,
        &["post", "--intent", &intent, "--evidence", &f.evidence],
    );
    assert_eq!(text(&ordinary_retry, "event"), "recorded");
    assert_eq!(text(&ordinary_retry, "vid"), text(&committed, "vid"));
    assert_eq!(head(&f.book), committed_head);
    let reversal = ok(
        &f.book,
        &[
            "reverse",
            text(&committed, "vid"),
            "--reason",
            "WrongAmount",
            "--dry-run",
        ],
    );
    assert_eq!(text(&reversal, "class"), "Reversal");
    assert_eq!(text(&reversal, "effective_date"), "2026-03-10");
    let legs = get(&reversal, "legs").as_arr().unwrap();
    assert_eq!(text(&legs[0], "side"), "credit");
    assert_eq!(text(&legs[0], "amount"), "12.34 USD");
    let lineage = get(&reversal, "supersedes").as_arr().unwrap();
    assert_eq!(text(&lineage[0], "entry"), text(&committed, "vid"));
    assert_eq!(text(&lineage[0], "reason"), "WrongAmount");
    assert_eq!(head(&f.book), committed_head);
    let (code, reversed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&reversal, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", reversed.render());
    assert_eq!(get(&reversed, "already_recorded"), &Json::Bool(false));
}

#[test]
fn tampered_wrong_caller_and_stale_plans_cannot_publish_or_consume_the_key() {
    let f = Fixture::new();
    let intent = f.intent("replan", "7.25");
    let planned = f.plan(&intent);
    let before = head(&f.book);
    let encoded = text(&planned, "bytes");
    let (code, error) = run(
        &f.book,
        &["commit", "--plan", "-", "--as", "another-preparer"],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 7, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-011");
    assert_eq!(head(&f.book), before);
    // A lawful capability held by the original principal still has to
    // match the exact capability reviewed and authenticated by the plan.
    let (code, error) = run(
        &f.book,
        &["commit", "--plan", "-", "--grant", "read"],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), before);
    // Authentication is the final fixed field. A bit change remains a
    // decodable artifact, then must fail the book's authentic issuance check.
    let mut tampered = encoded.as_bytes().to_vec();
    let last = tampered.last_mut().expect("non-empty plan hex");
    *last = if *last == b'0' { b'1' } else { b'0' };
    let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(&tampered));
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), before);
    // A metadata-only publication is enough to invalidate the first-slice
    // same-snapshot contract; it need not change this entry's account balances.
    let later = write(&f.dir, "later.txt", "A later independent source document.");
    ok(
        &f.book,
        &[
            "document",
            "add",
            &later,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
    );
    let advanced = head(&f.book);
    assert!(advanced > before);
    let (code, error) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), advanced);
    let fresh = f.plan(&intent);
    assert_eq!(integer(&fresh, "snapshot_seq"), advanced);
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&fresh, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
}

/// fa-i7e: a typed document plans and commits as `fa post` does. The README's
/// example, `fa invoice … --dry-run --plan-out` then `fa commit --plan`, posts
/// an entry whose proposal digest is the dry run's. An invoice plan the book
/// has moved past is refused FA-REF-034 (exit 6) with a fresh plan of the
/// same invoice, which commits.
#[test]
fn a_typed_invoice_plan_commits_its_reviewed_proposal_and_goes_stale_like_a_post() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    let customer = write(
        &f.dir,
        "customer.json",
        r#"{"code":"ACME-CUST-17","kind":"Customer","name":"Acme Customer"}"#,
    );
    ok(&f.book, &["party", "add", &customer]);
    let source = write(&f.dir, "invoice.txt", "Invoice 10442 for ten widgets.");
    let evidence = ok(
        &f.book,
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(&evidence, "oid").to_string();
    let invoice = |number: &'static str| {
        vec![
            "invoice",
            "--party",
            "ACME-CUST-17",
            "--number",
            number,
            "--date",
            "2026-03-14",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            r#"qty=10 unit_price="125.00 USD""#,
            "--evidence",
            evidence.as_str(),
            "--dry-run",
        ]
    };

    let before = head(&f.book);
    let output = f.dir.join("inv-10442.plan");
    let output_path = output.display().to_string();
    let mut args = invoice("10442");
    args.extend(["--plan-out", output_path.as_str()]);
    let planned = ok(&f.book, &args);
    assert_eq!(text(&planned, "event"), "plan");
    assert_eq!(integer(&planned, "snapshot_seq"), before);
    assert_eq!(head(&f.book), before, "a dry run publishes nothing");
    let plan = fa::PostPlan::decode(&std::fs::read(&output).expect("saved plan"))
        .expect("canonical portable plan");
    let legs = &plan.proposal().legs;
    assert_eq!(legs.len(), 2, "receivable and revenue");
    assert!(legs.iter().all(|leg| leg.amount.mantissa == 125_000));
    let committed = ok(&f.book, &["commit", "--plan", &output_path]);
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    for field in ["plan_digest", "certificate_digest"] {
        assert_eq!(text(&committed, field), text(&planned, field));
    }
    let entry = ok(&f.book, &["entry", "show", text(&committed, "vid")]);
    assert_eq!(
        text(&entry, "proposal_digest"),
        text(&planned, "proposal_digest"),
        "the committed entry is the reviewed proposal"
    );

    let stale = text(&ok(&f.book, &invoice("10443")), "bytes").to_string();
    let moved = write(
        &f.dir,
        "moved.txt",
        "A document added between plan and commit.",
    );
    ok(
        &f.book,
        &[
            "document",
            "add",
            &moved,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let advanced = head(&f.book);
    let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(stale.as_bytes()));
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(
        head(&f.book),
        advanced,
        "nothing is committed for the caller"
    );
    let detail = get(&error, "detail");
    let changed = names(get(detail, "changed"));
    assert!(changed.contains(&"basis"), "{changed:?}");
    let fresh = get(detail, "fresh_plan");
    assert_eq!(integer(fresh, "snapshot_seq"), advanced);
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(fresh, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(text(&committed, "plan_digest"), text(fresh, "plan_digest"));
    assert_eq!(head(&f.book), advanced + 1);
}

/// fa-we7: a stale correction (Reversal and Replacement) or atomic batch
/// plan is refused the same way, with its fresh plan, which commits.
#[test]
fn stale_correction_and_batch_plans_carry_their_fresh_plans() {
    let f = Fixture::new();
    let mut documents = 0;
    let mut publish = || {
        documents += 1;
        let source = write(
            &f.dir,
            &format!("between-{documents}.txt"),
            &format!("Independent source document {documents}."),
        );
        ok(
            &f.book,
            &[
                "document",
                "add",
                &source,
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        );
        head(&f.book)
    };
    let stale_then_fresh = |stale: &str, advanced: i128, expected: &[&str]| {
        let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(stale.as_bytes()));
        assert_eq!(code, 6, "{}", error.render());
        assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
        assert_eq!(
            head(&f.book),
            advanced,
            "nothing is committed for the caller"
        );
        let detail = get(&error, "detail");
        assert_eq!(names(get(detail, "changed")), expected);
        let fresh = get(detail, "fresh_plan");
        assert_eq!(integer(fresh, "snapshot_seq"), advanced);
        assert_eq!(get(fresh, "period"), &Json::Null);
        let (code, committed) = run(
            &f.book,
            &["commit", "--plan", "-"],
            Some(text(fresh, "bytes").as_bytes()),
        );
        assert_eq!(code, 0, "{}", committed.render());
        assert_eq!(text(&committed, "plan_digest"), text(fresh, "plan_digest"));
        committed
    };

    let original = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("stale-original", "10.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let corrected = f.intent("stale-corrected", "12.00");
    let planned = ok(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &corrected,
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
    );
    assert_eq!(text(&planned, "event"), "replacement_plan");
    let stale = text(&planned, "bytes").to_string();
    let advanced = publish();
    let committed = stale_then_fresh(&stale, advanced, &["basis"]);
    assert_eq!(text(&committed, "event"), "replacement_plan_committed");

    let batch = write(
        &f.dir,
        "stale-batch.json",
        &format!(
            r#"{{"idempotency_key":"stale-batch","intents":[{{"effective_date":"2026-03-12","idempotency_key":"stale-batch-1","evidence":["{ev}"],"legs":[{{"side":"debit","account":"1000","amount":"1.00 USD"}},{{"side":"credit","account":"4000","amount":"1.00 USD"}}]}},{{"effective_date":"2026-03-13","idempotency_key":"stale-batch-2","evidence":["{ev}"],"legs":[{{"side":"debit","account":"1000","amount":"2.00 USD"}},{{"side":"credit","account":"4000","amount":"2.00 USD"}}]}}]}}"#,
            ev = f.evidence
        ),
    );
    let planned = ok(&f.book, &["post", "--intent", &batch, "--dry-run"]);
    assert_eq!(text(&planned, "event"), "batch_plan");
    let stale = text(&planned, "bytes").to_string();
    let advanced = publish();
    let committed = stale_then_fresh(&stale, advanced, &["basis", "effects"]);
    assert_eq!(text(&committed, "event"), "batch_plan_committed");
}

fn names(value: &Json) -> Vec<&str> {
    match value {
        Json::Arr(items) => items.iter().map(|i| i.as_str().expect("name")).collect(),
        other => panic!("changed must be a list: {other:?}"),
    }
}

/// fa-we7, plan §10.4: a stale plan is refused with PlanInvalidated naming
/// what changed and carrying a fresh plan of the same intent at the current
/// head, never committed for the caller; the fresh plan commits as
/// reviewed. A different acting capability is named the same way. An
/// intent that can no longer be planned carries that refusal instead.
#[test]
fn a_stale_plan_refusal_carries_a_fresh_plan_and_names_what_changed() {
    let f = Fixture::new();
    let intent = f.intent("fresh", "4.50");
    let stale = text(&f.plan(&intent), "bytes").to_string();
    let later = write(&f.dir, "later.txt", "Another independent source document.");
    let add = [
        "document",
        "add",
        later.as_str(),
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ];
    ok(&f.book, &add);
    let advanced = head(&f.book);
    let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(stale.as_bytes()));
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-034");
    assert_eq!(
        head(&f.book),
        advanced,
        "nothing is committed for the caller"
    );
    let detail = get(&error, "detail");
    let changed = names(get(detail, "changed"));
    assert!(changed.contains(&"basis"), "{changed:?}");
    for same in [
        "capability",
        "entry",
        "period",
        "security_policy_epoch",
        "effects",
    ] {
        assert!(!changed.contains(&same), "{same}: {changed:?}");
    }
    assert_eq!(get(detail, "replan_refusal"), &Json::Null);
    let fresh = get(detail, "fresh_plan");
    assert_eq!(integer(fresh, "snapshot_seq"), advanced);
    assert_eq!(text(fresh, "period"), "FY2026-P03");
    assert!(text(&error, "fix").contains("fa commit --plan -"));
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(fresh, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(text(&committed, "plan_digest"), text(fresh, "plan_digest"));
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));

    // Another acting capability: named, and the fresh plan binds the caller's.
    let other = text(&f.plan(&f.intent("other", "1.25")), "bytes").to_string();
    let wider = ["commit", "--plan", "-", "--grant", "read"];
    let (code, error) = run(&f.book, &wider, Some(other.as_bytes()));
    assert_eq!(code, 6, "{}", error.render());
    let detail = get(&error, "detail");
    let changed = names(get(detail, "changed"));
    assert!(changed.contains(&"capability"), "{changed:?}");
    assert!(!changed.contains(&"basis"), "{changed:?}");
    let fresh = text(get(detail, "fresh_plan"), "bytes").to_string();
    let (code, committed) = run(&f.book, &wider, Some(fresh.as_bytes()));
    assert_eq!(code, 0, "{}", committed.render());

    // A launch-bound session (MCP) gets the same fresh plan, and the fix
    // names its commit tool; the fresh plan commits through it.
    let authority = LaunchAuthority::new(
        f.book.clone(),
        None,
        "operator",
        LaunchProfile::Preparer,
        &["post"],
    )
    .expect("launch authority");
    let bound = text(&f.plan(&f.intent("bound", "3.00")), "bytes").to_string();
    let moved = write(
        &f.dir,
        "moved.txt",
        "A source document between plan and commit.",
    );
    ok(
        &f.book,
        &[
            "document",
            "add",
            &moved,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
    );
    let (code, error) = commit_bound(&authority, &bound);
    assert_eq!(code, 6, "{}", error.render());
    assert!(
        text(&error, "fix").contains("fa_post_commit_plan"),
        "{}",
        error.render()
    );
    let detail = get(&error, "detail");
    assert_eq!(names(get(detail, "changed")), vec!["basis"]);
    let (code, committed) = commit_bound(&authority, text(get(detail, "fresh_plan"), "bytes"));
    assert_eq!(code, 0, "{}", committed.render());

    // Recorded meanwhile from a later plan: the stale one cannot be planned
    // again, and its refusal says so.
    let twice = f.intent("twice", "2.00");
    let first = text(&f.plan(&twice), "bytes").to_string();
    let again = write(&f.dir, "again.txt", "A third independent source document.");
    ok(
        &f.book,
        &[
            "document",
            "add",
            &again,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
    );
    let second = text(&f.plan(&twice), "bytes").to_string();
    let (code, committed) = run(&f.book, &["commit", "--plan", "-"], Some(second.as_bytes()));
    assert_eq!(code, 0, "{}", committed.render());
    let recorded = head(&f.book);
    let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(first.as_bytes()));
    assert_eq!(code, 6, "{}", error.render());
    assert_eq!(head(&f.book), recorded);
    let detail = get(&error, "detail");
    assert_eq!(get(detail, "fresh_plan"), &Json::Null);
    assert_eq!(get(detail, "changed"), &Json::Null);
    let replan = get(detail, "replan_refusal");
    assert_eq!(text(replan, "refusal_id"), "FA-REF-034");
    assert!(
        text(replan, "message").contains("already recorded"),
        "{replan:?}"
    );
}

#[test]
fn law_refusals_and_artifact_output_failures_do_not_emit_a_plan_or_write() {
    let f = Fixture::new();
    let good = f.intent("good", "5.00");
    let bad = write(
        &f.dir,
        "unbalanced.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"bad","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"4000","amount":"4.99 USD"}]}"#,
    );
    let before = head(&f.book);
    let output = f.dir.join("refused.plan");
    let (code, error) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &bad,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &output.display().to_string(),
        ],
        None,
    );
    assert_eq!(code, 3, "{}", error.render());
    assert_eq!(text(&error, "refusal_id"), "FA-REF-001");
    assert!(!output.exists());
    assert_eq!(head(&f.book), before);
    let existing = write(&f.dir, "existing.plan", "KEEP THIS ARTIFACT");
    for extra in [
        vec!["--plan-out", existing.as_str()],
        vec!["--dry-run", "--plan-out", existing.as_str()],
        vec!["--dry-run", "--plan-out", "-"],
        vec!["--dry-run", "--balancing", "2"],
    ] {
        let mut args = vec!["post", "--intent", &good, "--evidence", &f.evidence];
        args.extend(extra);
        let (code, error) = run(&f.book, &args, None);
        assert_eq!(code, 2, "{}", error.render());
        assert_eq!(head(&f.book), before);
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "KEEP THIS ARTIFACT"
        );
    }
    for bytes in [
        b"not a plan".as_slice(),
        b"FA-POST-PLAN\0\x01".as_slice(),
        b"00ff".as_slice(),
    ] {
        let (code, error) = run(&f.book, &["commit", "--plan", "-"], Some(bytes));
        assert_eq!(code, 2, "{}", error.render());
        assert_eq!(head(&f.book), before);
    }
}

#[test]
fn balancing_plans_bind_requested_and_resolved_amounts_across_processes() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("seed-balancing", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let intent = f.intent("planned-balancing", "50.00");
    let output = f.dir.join("balancing.plan");
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--balancing",
            "0",
            "--dry-run",
            "--plan-out",
            &output.display().to_string(),
        ],
    );
    assert_eq!(text(&planned, "event"), "plan");
    assert_eq!(text(&planned, "requested"), "50.00 USD");
    assert_eq!(text(&planned, "moved"), "20.00 USD");
    assert_eq!(head(&f.book), before);
    for leg in get(&planned, "legs").as_arr().unwrap() {
        assert_eq!(text(leg, "amount"), "20.00 USD");
    }
    let plan = fa::PostPlan::decode(&std::fs::read(&output).unwrap()).unwrap();
    for leg in &plan.intent().proposal().legs {
        assert_eq!(leg.amount.mantissa, 5000);
    }
    for leg in &plan.proposal().legs {
        assert_eq!(leg.amount.mantissa, 2000);
    }
    let committed = ok(
        &f.book,
        &["commit", "--plan", &output.display().to_string()],
    );
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    let entry = ok(&f.book, &["entry", "show", text(&committed, "vid")]);
    assert_eq!(
        text(&entry, "proposal_digest"),
        text(&planned, "proposal_digest")
    );
    let committed_head = head(&f.book);
    assert_eq!(committed_head, before + 1);
    let (code, retried) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", retried.render());
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(text(&retried, "vid"), text(&committed, "vid"));
    assert_eq!(head(&f.book), committed_head);
    ok(&f.book, &["verify", "availability"]);
    // The cap is exhausted. Planning must refuse, not invent a zero entry.
    let full = f.intent("no-room", "1.00");
    let (code, refused) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &full,
            "--evidence",
            &f.evidence,
            "--balancing",
            "0",
            "--dry-run",
        ],
        None,
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(head(&f.book), committed_head);
}

#[test]
fn balancing_plan_refuses_availability_drift_and_replans_the_original_request() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("seed-drift", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let intent = f.intent("drifting-balancing", "50.00");
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--balancing",
            "0",
            "--dry-run",
        ],
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("consume-room", "5.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let before = head(&f.book);
    let (code, refused) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned, "bytes").as_bytes()),
    );
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(head(&f.book), before);
    let fresh = get(get(&refused, "detail"), "fresh_plan");
    assert_ne!(fresh, &Json::Null, "{}", refused.render());
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(fresh, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    let shown = ok(&f.book, &["entry", "show", text(&committed, "vid")]);
    for leg in get(&shown, "legs").as_arr().unwrap() {
        assert_eq!(text(leg, "amount"), "15.00 USD");
    }
    ok(&f.book, &["verify", "availability"]);
}

#[test]
fn balancing_scenario_uses_fork_availability_and_keeps_trunk_unchanged() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("seed-scenario", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    ok(&f.book, &["scenario", "fork", "capped"]);
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("trunk-room", "5.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let before = get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows").clone();
    let intent = f.intent("scenario-balancing", "50.00");
    let argv = [
        "post",
        "--intent",
        &intent,
        "--evidence",
        &f.evidence,
        "--balancing",
        "0",
        "--scenario",
        "capped",
    ];
    let planned = ok(&f.book, &argv);
    assert_eq!(text(&planned, "event"), "scenario_run");
    let repeated = ok(&f.book, &argv);
    assert_eq!(get(&repeated, "already_recorded"), &Json::Bool(true));
    let diff = ok(
        &f.book,
        &["scenario", "diff", "capped", "--period", "FY2026-P03"],
    );
    let rows = get(&diff, "rows").as_arr().unwrap();
    let cash = rows.iter().find(|row| text(row, "code") == "1000").unwrap();
    assert_eq!(text(cash, "delta"), "20.00 USD");
    // What moves is decided each time the scenario runs, so its screen says
    // that the amount shown is only the one asked for.
    let shown = ok(&f.book, &["scenario", "show", "capped"]);
    let balancing = get(get(&list(&shown, "intents")[0], "content"), "balancing");
    assert_eq!(text(balancing, "requested"), "50.00 USD");
    assert_eq!(get(balancing, "moved"), &Json::Null);
    let screen = human(&f.book, &["scenario", "show", "capped"]);
    assert!(
        screen.contains("balancing leg 0: asks for 50.00 USD; the account's limit decides"),
        "{screen}"
    );
    assert_eq!(
        get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows"),
        &before
    );
    ok(&f.book, &["verify", "availability"]);
}

#[test]
fn ordered_balancing_draft_promotes_the_reviewed_amounts_atomically() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("draft-seed", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let before_rows = get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows").clone();
    ok(&f.book, &["draft", "new", "ordered", "--as", "preparer"]);
    let first = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("draft-first", "5.00"),
            "--evidence",
            &f.evidence,
            "--draft",
            "ordered",
            "--as",
            "preparer",
        ],
    );
    assert_eq!(get(&first, "requested"), &Json::Null);
    assert_eq!(get(&first, "moved"), &Json::Null);
    let capped = f.intent("draft-capped", "50.00");
    let args = [
        "post",
        "--intent",
        &capped,
        "--evidence",
        &f.evidence,
        "--draft",
        "ordered",
        "--as",
        "preparer",
        "--balancing",
        "0",
    ];
    let second = ok(&f.book, &args);
    assert_eq!(text(&second, "event"), "draft_planned");
    assert_eq!(text(&second, "requested"), "50.00 USD");
    assert_eq!(text(&second, "moved"), "15.00 USD");
    let planned_head = head(&f.book);
    let retry = ok(&f.book, &args);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(get(&retry, "plan_digest"), &Json::Null);
    assert_eq!(get(&retry, "requested"), &Json::Null);
    assert_eq!(get(&retry, "moved"), &Json::Null);
    assert_eq!(head(&f.book), planned_head);
    assert_eq!(
        get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows"),
        &before_rows,
    );
    let rehearsal = ok(
        &f.book,
        &["tb", "--period", "FY2026-P03", "--branch", "draft:ordered"],
    );
    let cash = get(&rehearsal, "rows")
        .as_arr()
        .unwrap()
        .iter()
        .find(|row| text(row, "code") == "1000")
        .unwrap();
    assert_eq!(text(cash, "debits"), "100.00 USD");
    assert_eq!(head(&f.book), planned_head);
    // fa-r8zg.43: the approver reads the amounts that post, not the 50.00
    // that was asked for.
    let show = ["draft", "show", "ordered", "--as", "controller"];
    let shown = ok(&f.book, &show);
    let content = get(&list(&shown, "intents")[1], "content");
    for leg in list(content, "legs") {
        assert_eq!(text(leg, "amount"), "15.00 USD");
    }
    let balancing = get(content, "balancing");
    assert_eq!(integer(balancing, "leg"), 0);
    assert_eq!(text(balancing, "requested"), "50.00 USD");
    assert_eq!(text(balancing, "moved"), "15.00 USD");
    let screen = human(&f.book, &show);
    assert!(
        screen.contains("balancing leg 0: asked for 50.00 USD, moves 15.00 USD"),
        "{screen}"
    );
    let promote = ["draft", "promote", "ordered", "--as", "controller", "--yes"];
    let promoted = ok(&f.book, &promote);
    assert_eq!(text(&promoted, "event"), "draft_promoted");
    assert_eq!(head(&f.book), planned_head + 1);
    let entries = get(&promoted, "entries").as_arr().unwrap();
    assert_eq!(entries.len(), 2);
    for ((planned, amount), id) in [(&first, "5.00 USD"), (&second, "15.00 USD")]
        .into_iter()
        .zip(entries)
    {
        assert_eq!(id.as_str().unwrap(), text(planned, "entry"));
        let shown = ok(&f.book, &["entry", "show", text(planned, "entry")]);
        assert_eq!(
            text(&shown, "proposal_digest"),
            text(planned, "proposal_digest")
        );
        assert_eq!(
            integer(&shown, "recorded_at"),
            integer(&promoted, "recorded_at")
        );
        for leg in get(&shown, "legs").as_arr().unwrap() {
            assert_eq!(text(leg, "amount"), amount);
        }
    }
    let after = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(get(&after, "rows"), get(&rehearsal, "rows"));
    let retry = ok(&f.book, &promote);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(head(&f.book), planned_head + 1);
    ok(&f.book, &["verify", "availability"]);
}

#[test]
fn balancing_draft_drift_refuses_append_and_promotion_without_writes() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("drift-draft-seed", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    ok(&f.book, &["draft", "new", "drifting", "--as", "preparer"]);
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("drift-draft-cap", "50.00"),
            "--evidence",
            &f.evidence,
            "--draft",
            "drifting",
            "--as",
            "preparer",
            "--balancing",
            "0",
        ],
    );
    assert_eq!(text(&planned, "moved"), "20.00 USD");
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("drift-trunk", "5.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let before = head(&f.book);
    let before_rows = get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows").clone();
    let before_draft = ok(&f.book, &["draft", "show", "drifting"]);
    let tail = write(
        &f.dir,
        "drift-tail.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"drift-tail","legs":[{"side":"credit","account":"1000","amount":"1.00 USD"},{"side":"debit","account":"4000","amount":"1.00 USD"}]}"#,
    );
    for args in [
        vec![
            "draft",
            "promote",
            "drifting",
            "--as",
            "controller",
            "--yes",
        ],
        vec![
            "post",
            "--intent",
            &tail,
            "--evidence",
            &f.evidence,
            "--draft",
            "drifting",
            "--as",
            "preparer",
        ],
    ] {
        let (code, refused) = run(&f.book, &args, None);
        assert_eq!(code, 6, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
        assert_eq!(head(&f.book), before);
        assert_eq!(ok(&f.book, &["draft", "show", "drifting"]), before_draft);
        assert_eq!(
            get(&ok(&f.book, &["tb", "--period", "FY2026-P03"]), "rows"),
            &before_rows,
        );
        assert_eq!(
            get(
                &ok(&f.book, &["entry", "show", text(&planned, "entry")]),
                "found"
            ),
            &Json::Bool(false),
        );
    }
    ok(&f.book, &["verify", "availability"]);
}

#[test]
fn a_draft_receipt_applies_to_an_unpublished_invoice_and_refuses_overapplication() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &["draft", "new", "collections", "--as", "preparer"],
    );
    let invoice = write(
        &f.dir,
        "draft-invoice.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"draft-invoice","description":"The retained invoice seal","legs":[{"side":"debit","account":"1200","amount":"50.00 USD"},{"side":"credit","account":"4000","amount":"50.00 USD"}]}"#,
    );
    let invoice = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &invoice,
            "--evidence",
            &f.evidence,
            "--draft",
            "collections",
            "--as",
            "preparer",
        ],
    );
    let receipt = |key: &str, amount: &str| {
        write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-11","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"1200","amount":"{amount} USD","settles":[{{"entry":"{}","ordinal":0,"amount":"{amount} USD"}}]}}]}}"#,
                text(&invoice, "entry"),
            ),
        )
    };
    let receipt_file = receipt("draft-receipt", "20.00");
    let argv = [
        "post",
        "--intent",
        &receipt_file,
        "--evidence",
        &f.evidence,
        "--draft",
        "collections",
        "--as",
        "preparer",
    ];
    let applied = ok(&f.book, &argv);
    let before = head(&f.book);
    assert_eq!(
        get(&ok(&f.book, &argv), "already_recorded"),
        &Json::Bool(true)
    );
    assert_eq!(head(&f.book), before);
    let before_draft = ok(&f.book, &["draft", "show", "collections"]);
    let excess = receipt("draft-excess", "31.00");
    let (code, refused) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &excess,
            "--evidence",
            &f.evidence,
            "--draft",
            "collections",
            "--as",
            "preparer",
        ],
        None,
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-072");
    assert_eq!(head(&f.book), before);
    assert_eq!(ok(&f.book, &["draft", "show", "collections"]), before_draft);
    for planned in [&invoice, &applied] {
        assert_eq!(
            get(
                &ok(&f.book, &["entry", "show", text(planned, "entry")]),
                "found"
            ),
            &Json::Bool(false)
        );
    }
    let promoted = ok(
        &f.book,
        &[
            "draft",
            "promote",
            "collections",
            "--as",
            "controller",
            "--yes",
        ],
    );
    assert_eq!(head(&f.book), before + 1);
    for planned in [&invoice, &applied] {
        let stored = ok(&f.book, &["entry", "show", text(planned, "entry")]);
        assert_eq!(
            integer(&stored, "recorded_at"),
            integer(&promoted, "recorded_at")
        );
        assert_eq!(
            text(&stored, "proposal_digest"),
            text(planned, "proposal_digest")
        );
    }
    let items = ok(&f.book, &["open-items", "--account", "1200"]);
    let rows = get(&items, "items").as_arr().unwrap();
    assert_eq!(integer(&items, "count"), 2);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .filter(|row| text(row, "open") != "0.00 USD")
            .count(),
        1,
        "only the invoice remains open: {}",
        items.render()
    );
    for (planned, ordinal, side, original, applied_amount, applied_out, open) in [
        (
            &invoice,
            0,
            "debit",
            "50.00 USD",
            "20.00 USD",
            "0.00 USD",
            "30.00 USD",
        ),
        (
            &applied,
            1,
            "credit",
            "20.00 USD",
            "0.00 USD",
            "20.00 USD",
            "0.00 USD",
        ),
    ] {
        let row = rows
            .iter()
            .find(|row| text(row, "entry") == text(planned, "entry"))
            .unwrap();
        assert_eq!(integer(row, "ordinal"), ordinal);
        assert_eq!(text(row, "side"), side);
        assert_eq!(text(row, "original"), original);
        assert_eq!(text(row, "applied"), applied_amount);
        assert_eq!(text(row, "applied_out"), applied_out);
        assert_eq!(text(row, "open"), open);
        let applications = get(row, "applications").as_arr().unwrap();
        if ordinal == 0 {
            assert_eq!(applications.len(), 1);
            assert_eq!(text(&applications[0], "entry"), text(&applied, "entry"));
            assert_eq!(integer(&applications[0], "ordinal"), 1);
            assert_eq!(text(&applications[0], "amount"), "20.00 USD");
            assert_eq!(
                integer(&applications[0], "recorded_at"),
                integer(&promoted, "recorded_at")
            );
            assert_eq!(get(&applications[0], "live"), &Json::Bool(true));
        } else {
            assert!(applications.is_empty());
        }
    }
    ok(&f.book, &["verify", "open-items"]);
    // Once promoted, the immutable trunk target supplies the same digest:
    // retrying the original receipt does not need an open draft rehearsal.
    assert_eq!(
        get(&ok(&f.book, &argv), "already_recorded"),
        &Json::Bool(true)
    );
    assert_eq!(head(&f.book), before + 1);
}

#[test]
fn a_draft_resolves_the_actual_capped_hold_and_publishes_the_target_derived_identity() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("dependency-seed", "80.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    ok(&f.book, &["draft", "new", "holds", "--as", "preparer"]);
    let hold = ok(
        &f.book,
        &[
            "reserve",
            "--intent",
            &f.intent("draft-hold", "50.00"),
            "--evidence",
            &f.evidence,
            "--draft",
            "holds",
            "--as",
            "preparer",
            "--balancing",
            "0",
        ],
    );
    assert_eq!(text(&hold, "requested"), "50.00 USD");
    assert_eq!(text(&hold, "moved"), "20.00 USD");
    let resolution = |key: &str, amount: &str| {
        write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-11","idempotency_key":"{key}","resolves":"{}","disposition":"posts","amount":"{amount} USD"}}"#,
                text(&hold, "entry")
            ),
        )
    };
    let before = head(&f.book);
    let excessive = resolution("draft-over-hold", "25.00");
    let (code, refused) = run(
        &f.book,
        &[
            "resolve",
            "--intent",
            &excessive,
            "--evidence",
            &f.evidence,
            "--draft",
            "holds",
            "--as",
            "preparer",
        ],
        None,
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-061");
    assert_eq!(head(&f.book), before);
    let resolution_file = resolution("draft-partial-hold", "10.00");
    let argv = [
        "resolve",
        "--intent",
        &resolution_file,
        "--evidence",
        &f.evidence,
        "--draft",
        "holds",
        "--as",
        "preparer",
    ];
    let resolved = ok(&f.book, &argv);
    let target = fgdb_types::VId(u128::from_str_radix(text(&hold, "entry"), 16).unwrap());
    assert_eq!(
        text(&resolved, "entry"),
        format!("{:032x}", fa_journal::rows::resolution_vid(target).0)
    );
    assert_eq!(
        get(&ok(&f.book, &argv), "already_recorded"),
        &Json::Bool(true)
    );
    let before_promotion = head(&f.book);
    let promoted = ok(
        &f.book,
        &["draft", "promote", "holds", "--as", "controller", "--yes"],
    );
    let entries = get(&promoted, "entries").as_arr().unwrap();
    assert_eq!(
        entries,
        &[
            Json::Str(text(&hold, "entry").into()),
            Json::Str(text(&resolved, "entry").into())
        ]
    );
    assert_eq!(head(&f.book), before_promotion + 1);
    for (planned, amount) in [(&hold, "20.00 USD"), (&resolved, "10.00 USD")] {
        let stored = ok(&f.book, &["entry", "show", text(planned, "entry")]);
        assert_eq!(
            text(&stored, "proposal_digest"),
            text(planned, "proposal_digest")
        );
        assert_eq!(
            integer(&stored, "recorded_at"),
            integer(&promoted, "recorded_at")
        );
        for leg in get(&stored, "legs").as_arr().unwrap() {
            assert_eq!(text(leg, "amount"), amount);
        }
    }
    let tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let cash = get(&tb, "rows")
        .as_arr()
        .unwrap()
        .iter()
        .find(|row| text(row, "code") == "1000")
        .unwrap();
    assert_eq!(text(cash, "debits"), "90.00 USD");
    assert_eq!(text(cash, "debits_pending"), "0.00 USD");
    ok(&f.book, &["verify", "availability"]);
}

#[test]
fn a_draft_dependency_retry_survives_discard_or_changed_capped_availability() {
    for discard in [false, true] {
        let f = Fixture::with_chart(
            r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        );
        ok(
            &f.book,
            &[
                "post",
                "--intent",
                &f.intent("retry-seed", "80.00"),
                "--evidence",
                &f.evidence,
            ],
        );
        ok(&f.book, &["draft", "new", "retry-hold", "--as", "preparer"]);
        let hold = ok(
            &f.book,
            &[
                "reserve",
                "--intent",
                &f.intent("retry-hold", "50.00"),
                "--evidence",
                &f.evidence,
                "--draft",
                "retry-hold",
                "--as",
                "preparer",
                "--balancing",
                "0",
            ],
        );
        assert_eq!(text(&hold, "moved"), "20.00 USD");
        let resolution = write(
            &f.dir,
            "retry-resolution.json",
            &format!(
                r#"{{"effective_date":"2026-03-11","idempotency_key":"retry-resolution","resolves":"{}","disposition":"posts","amount":"10.00 USD"}}"#,
                text(&hold, "entry")
            ),
        );
        let argv = [
            "resolve",
            "--intent",
            &resolution,
            "--evidence",
            &f.evidence,
            "--draft",
            "retry-hold",
            "--as",
            "preparer",
        ];
        let recorded = ok(&f.book, &argv);
        if discard {
            ok(
                &f.book,
                &["draft", "discard", "retry-hold", "--as", "preparer"],
            );
        } else {
            ok(
                &f.book,
                &[
                    "post",
                    "--intent",
                    &f.intent("outside-draft", "5.00"),
                    "--evidence",
                    &f.evidence,
                ],
            );
        }
        let before = head(&f.book);
        let before_draft = ok(&f.book, &["draft", "show", "retry-hold"]);
        let retry = ok(&f.book, &argv);
        assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
        assert_eq!(text(&retry, "entry"), text(&recorded, "entry"));
        assert_eq!(
            text(&retry, "control_entry"),
            text(&recorded, "control_entry")
        );
        assert_eq!(
            integer(&retry, "recorded_at"),
            integer(&recorded, "recorded_at")
        );
        assert_eq!(head(&f.book), before);
        assert_eq!(ok(&f.book, &["draft", "show", "retry-hold"]), before_draft);
        for planned in [&hold, &recorded] {
            assert_eq!(
                get(
                    &ok(&f.book, &["entry", "show", text(planned, "entry")]),
                    "found"
                ),
                &Json::Bool(false)
            );
        }
    }
}

#[test]
fn a_draft_reversal_uses_the_retained_target_and_cannot_read_another_owners_draft() {
    let f = Fixture::new();
    ok(
        &f.book,
        &["draft", "new", "corrections", "--as", "preparer"],
    );
    let original = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("draft-correction", "7.00"),
            "--evidence",
            &f.evidence,
            "--draft",
            "corrections",
            "--as",
            "preparer",
        ],
    );
    let reversal_file = write(
        &f.dir,
        "draft-reversal.json",
        &format!(
            r#"{{"class":"Reversal","effective_date":"2026-03-10","idempotency_key":"draft-reversal","reverses":"{}","reason":"WrongAmount"}}"#,
            text(&original, "entry")
        ),
    );
    let before = head(&f.book);
    let (code, refused) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &reversal_file,
            "--draft",
            "corrections",
            "--as",
            "intruder",
        ],
        None,
    );
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(head(&f.book), before);
    let reversed = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &reversal_file,
            "--draft",
            "corrections",
            "--as",
            "preparer",
        ],
    );
    let target = fgdb_types::VId(u128::from_str_radix(text(&original, "entry"), 16).unwrap());
    assert_eq!(
        text(&reversed, "entry"),
        format!("{:032x}", fa_journal::rows::reversal_vid(target).0)
    );
    let promoted = ok(
        &f.book,
        &[
            "draft",
            "promote",
            "corrections",
            "--as",
            "controller",
            "--yes",
        ],
    );
    let stored = ok(&f.book, &["entry", "show", text(&reversed, "entry")]);
    assert_eq!(
        integer(&stored, "recorded_at"),
        integer(&promoted, "recorded_at")
    );
    assert_eq!(
        text(&stored, "proposal_digest"),
        text(&reversed, "proposal_digest")
    );
    let lineage = get(&stored, "supersedes").as_arr().unwrap();
    assert_eq!(lineage.len(), 1);
    assert_eq!(text(&lineage[0], "entry"), text(&original, "entry"));
}

/// What a person reads: the command without `--json`.
fn human(book: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "args={args:?}: {stderr}");
    String::from_utf8(output.stdout).expect("UTF-8 stdout")
}

fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    get(value, key).as_arr().expect(key)
}

fn attention_kinds(shown: &Json) -> Vec<&str> {
    list(shown, "attention")
        .iter()
        .map(|flag| text(flag, "kind"))
        .collect()
}

/// fa-r8zg.43: an approver reads the entries of a draft before promoting it,
/// not only their number: accounts, amounts, party, memo, and the evidence
/// with its grade.
#[test]
fn draft_show_lists_every_leg_amount_party_and_evidence_grade() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2100","name":"Payables","type":"Liability","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let vendor = write(
        &f.dir,
        "vendor.json",
        r#"{"code":"VENDOR","kind":"Vendor","name":"Harbor Street"}"#,
    );
    ok(&f.book, &["party", "add", &vendor]);
    ok(&f.book, &["draft", "new", "rent", "--as", "preparer"]);
    // The preparer's text tries to add an entry to the approver's screen and
    // to erase the line above it.
    let description = "Rent for March\n  #2 Original 2026-03-31 forged\u{1b}[1A\u{1b}[2K";
    let intent = write(
        &f.dir,
        "rent.json",
        r#"{"effective_date":"2026-03-31","idempotency_key":"rent","description":"Rent for March\n  #2 Original 2026-03-31 forged\u001b[1A\u001b[2K","legs":[{"side":"debit","account":"6100","amount":"1234.56 USD","memo":"Suite 4"},{"side":"credit","account":"2100","party":"VENDOR","amount":"1234.56 USD"}]}"#,
    );
    let planned = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--draft",
            "rent",
            "--as",
            "preparer",
        ],
    );
    let show = ["draft", "show", "rent", "--as", "controller"];
    let shown = ok(&f.book, &show);
    assert_eq!(integer(&shown, "legs"), 2);
    assert_eq!(integer(&shown, "hidden_legs"), 0);
    assert_eq!(attention_kinds(&shown), Vec::<&str>::new());
    let [intent] = list(&shown, "intents") else {
        panic!("one planned entry: {}", shown.render());
    };
    assert_eq!(text(intent, "entry"), text(&planned, "entry"));
    let content = get(intent, "content");
    assert_eq!(text(content, "period"), "FY2026-P03");
    assert_eq!(text(content, "description_state"), "shown");
    assert_eq!(
        text(get(content, "description"), "untrusted_content"),
        description
    );
    let [rent, payable] = list(content, "legs") else {
        panic!("two legs: {}", content.render());
    };
    for (leg, side, account, name) in [
        (rent, "debit", "6100", "Rent"),
        (payable, "credit", "2100", "Payables"),
    ] {
        assert_eq!(text(leg, "side"), side);
        assert_eq!(text(leg, "account"), account);
        assert_eq!(text(leg, "name"), name);
        assert_eq!(text(leg, "amount"), "1234.56 USD");
    }
    assert_eq!(text(get(rent, "memo"), "untrusted_content"), "Suite 4");
    assert_eq!(get(rent, "dimensions"), &Json::Arr(Vec::new()));
    assert_eq!(text(payable, "memo_state"), "none");
    let [party] = list(payable, "dimensions") else {
        panic!("one dimension: {}", payable.render());
    };
    assert_eq!(text(party, "dimension"), "party");
    assert_eq!(text(party, "code"), "VENDOR");
    let [document] = list(content, "documents") else {
        panic!("one document: {}", content.render());
    };
    assert_eq!(text(document, "document_oid"), f.evidence);
    assert_eq!(text(document, "kind"), "Receipt");
    assert_eq!(text(document, "grade"), "HumanUpload");

    let screen = human(&f.book, &show);
    for part in [
        "6100 \"Rent\"",
        "2100 \"Payables\"",
        "1234.56 USD",
        "party:VENDOR",
        "memo=\"Suite 4\"",
        "Receipt, grade HumanUpload",
        text(&shown, "source_digest"),
    ] {
        assert!(screen.contains(part), "{part} is missing:\n{screen}");
    }
    assert!(!screen.contains('\u{1b}'), "{screen:?}");
    let entries = screen.lines().filter(|line| line.starts_with("  #"));
    assert_eq!(entries.count(), 1, "a description forged a line:\n{screen}");

    // The owner cannot approve it, and a ceiling below a leg says which leg.
    let owned = ok(&f.book, &["draft", "show", "rent", "--as", "preparer"]);
    assert_eq!(attention_kinds(&owned), ["OwnDraft"]);
    let token = f.dir.join("capped.token");
    let token = token.to_str().unwrap();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "controller",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "approve",
            "--ceiling",
            "1000.00 USD",
            "--out",
            token,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "approve",
        ],
    );
    let capped = ok(&f.book, &["--token", token, "draft", "show", "rent"]);
    assert_eq!(attention_kinds(&capped), ["AboveCeiling", "AboveCeiling"]);
    let flag = &list(&capped, "attention")[1];
    assert_eq!((integer(flag, "entry"), integer(flag, "leg")), (0, 1));
    assert!(text(flag, "message").contains("above your ceiling of 1000.00 USD"));
}

/// fa-r8zg.43: legs alone do not say what an entry does. The approver of a
/// payment, a reversal, a void, a timed reservation and an accrual reads
/// which invoice is paid, which entry is undone, which reservation is
/// released, and what happens later.
#[test]
fn draft_show_says_what_each_entry_settles_reverses_releases_and_schedules() {
    let f = Fixture::with_book(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        &["--time-zone", "UTC"],
    );
    // A timed reservation counts from a recorded clock reading.
    ok(&f.book, &["sweep", "now"]);
    let on_trunk = |verb: &str, key: &str, document: &str| {
        let intent = write(&f.dir, &format!("{key}.json"), document);
        let done = ok(
            &f.book,
            &[verb, "--intent", &intent, "--evidence", &f.evidence],
        );
        text(&done, "vid").to_string()
    };
    let invoice = on_trunk(
        "post",
        "terms-invoice",
        r#"{"effective_date":"2026-03-10","idempotency_key":"terms-invoice","legs":[{"side":"debit","account":"1200","amount":"50.00 USD"},{"side":"credit","account":"4000","amount":"50.00 USD"}]}"#,
    );
    let sale = on_trunk(
        "post",
        "terms-sale",
        r#"{"effective_date":"2026-03-10","idempotency_key":"terms-sale","legs":[{"side":"debit","account":"1000","amount":"12.00 USD"},{"side":"credit","account":"4000","amount":"12.00 USD"}]}"#,
    );
    let hold = on_trunk(
        "reserve",
        "terms-hold",
        r#"{"effective_date":"2026-03-10","idempotency_key":"terms-hold","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"4000","amount":"5.00 USD"}]}"#,
    );

    ok(&f.book, &["draft", "new", "terms", "--as", "preparer"]);
    for (verb, key, document) in [
        (
            "post",
            "terms-receipt",
            format!(
                r#"{{"effective_date":"2026-03-11","document_date":"2026-03-09","idempotency_key":"terms-receipt","legs":[{{"side":"debit","account":"1000","amount":"20.00 USD"}},{{"side":"credit","account":"1200","amount":"20.00 USD","settles":[{{"entry":"{invoice}","ordinal":0,"amount":"20.00 USD"}}]}}]}}"#
            ),
        ),
        (
            "post",
            "terms-reversal",
            format!(
                r#"{{"class":"Reversal","effective_date":"2026-03-10","idempotency_key":"terms-reversal","reverses":"{sale}","reason":"WrongAmount"}}"#
            ),
        ),
        (
            "resolve",
            "terms-void",
            format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"terms-void","resolves":"{hold}","disposition":"voids"}}"#
            ),
        ),
        (
            "reserve",
            "terms-timed",
            r#"{"effective_date":"2026-03-12","idempotency_key":"terms-timed","timeout_ns":7200000000000,"legs":[{"side":"debit","account":"1000","amount":"3.00 USD"},{"side":"credit","account":"4000","amount":"3.00 USD"}]}"#
                .to_string(),
        ),
        (
            "post",
            "terms-accrual",
            r#"{"class":"Adjusting","effective_date":"2026-03-31","idempotency_key":"terms-accrual","reverse_on":"2026-04-01","legs":[{"side":"debit","account":"1200","amount":"8.00 USD"},{"side":"credit","account":"4000","amount":"8.00 USD"}]}"#
                .to_string(),
        ),
    ] {
        let intent = write(&f.dir, &format!("{key}.json"), &document);
        let mut args = vec![verb, "--intent", &intent, "--draft", "terms"];
        args.extend(["--as", "preparer", "--yes"]);
        if document.contains("\"legs\"") {
            args.extend(["--evidence", &f.evidence]);
        }
        ok(&f.book, &args);
    }

    let show = ["draft", "show", "terms", "--as", "controller"];
    let shown = ok(&f.book, &show);
    let contents: Vec<&Json> = list(&shown, "intents")
        .iter()
        .map(|intent| get(intent, "content"))
        .collect();
    let [receipt, reversal, void, timed, accrual] = contents[..] else {
        panic!("five planned entries: {}", shown.render());
    };
    for content in &contents {
        assert_eq!(get(content, "whole"), &Json::Bool(true));
        assert_eq!(get(content, "other_terms"), &Json::Arr(Vec::new()));
    }
    assert_eq!(text(receipt, "document_date"), "2026-03-09");
    let [cash, receivable] = list(receipt, "legs") else {
        panic!("two legs: {}", receipt.render());
    };
    assert_eq!(get(cash, "settles"), &Json::Arr(Vec::new()));
    let [settled] = list(receivable, "settles") else {
        panic!("one settlement: {}", receivable.render());
    };
    assert_eq!(text(settled, "entry"), invoice);
    assert_eq!(integer(settled, "ordinal"), 0);
    assert_eq!(text(settled, "amount"), "20.00 USD");
    let [undone] = list(reversal, "supersedes") else {
        panic!("one reversed entry: {}", reversal.render());
    };
    assert_eq!(text(undone, "entry"), sale);
    assert_eq!(text(undone, "reason"), "WrongAmount");
    assert_eq!(text(void, "resolves"), hold);
    assert_eq!(text(void, "disposition"), "voids");
    assert_eq!(integer(timed, "timeout_ns"), 7_200_000_000_000);
    assert_eq!(text(accrual, "reverse_on"), "2026-04-01");

    // The screen, entry by entry, without the lines on evidence and warnings.
    let screen = human(&f.book, &show);
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for line in screen.lines() {
        if line.starts_with("  #") {
            entries.push(Vec::new());
        } else if let Some(entry) = entries.last_mut()
            && line.starts_with("    ")
            && !["evidence", "warning", "not checked"]
                .iter()
                .any(|part| line.trim_start().starts_with(part))
        {
            entry.push(line);
        }
    }
    let reason = integer(undone, "reason_code");
    let expected = [
        vec![
            "    debit   1000 \"Cash\"  20.00 USD".to_string(),
            "    credit  1200 \"Receivables\"  20.00 USD".to_string(),
            format!("      applies 20.00 USD to {invoice}:0"),
            "    document dated 2026-03-09".to_string(),
        ],
        vec![
            "    credit  1000 \"Cash\"  12.00 USD".to_string(),
            "    debit   4000 \"Revenue\"  12.00 USD".to_string(),
            format!("    Reverses {sale}; reason {reason} (WrongAmount)"),
        ],
        vec![format!("    voids the reservation {hold}")],
        vec![
            "    debit   1000 \"Cash\"  3.00 USD".to_string(),
            "    credit  4000 \"Revenue\"  3.00 USD".to_string(),
            "    reserves its amounts for 2 hour(s), then releases them".to_string(),
        ],
        vec![
            "    debit   1200 \"Receivables\"  8.00 USD".to_string(),
            "    credit  4000 \"Revenue\"  8.00 USD".to_string(),
            "    asks to be reversed on 2026-04-01".to_string(),
        ],
    ];
    assert_eq!(entries, expected, "{screen}");
}

/// Debits, credits and their pending parts by account code, as `fa tb` has them.
fn closing_balances(book: &Path, period: &str) -> std::collections::BTreeMap<String, [String; 4]> {
    list(&ok(book, &["tb", "--period", period]), "rows")
        .iter()
        .map(|row| {
            let amounts = ["debits", "credits", "debits_pending", "credits_pending"]
                .map(|field| text(row, field).to_string());
            (text(row, "code").to_string(), amounts)
        })
        .collect()
}

/// fa-r8zg.43: the effect an approver is shown is the effect the promotion
/// has, in every period the draft posts into and those after it, with
/// reservations apart from posted amounts.
#[test]
fn the_effect_table_shown_equals_the_balance_change_after_promotion() {
    const PERIODS: [&str; 2] = ["FY2026-P03", "FY2026-P04"];
    let f = Fixture::new();
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    let seed = f.intent("effect-seed", "80.00");
    ok(
        &f.book,
        &["post", "--intent", &seed, "--evidence", &f.evidence],
    );
    ok(&f.book, &["draft", "new", "effects", "--as", "preparer"]);
    let april = write(
        &f.dir,
        "effect-april.json",
        r#"{"effective_date":"2026-04-10","idempotency_key":"effect-april","legs":[{"side":"debit","account":"1000","amount":"7.00 USD"},{"side":"credit","account":"4000","amount":"7.00 USD"}]}"#,
    );
    for (verb, intent) in [
        ("post", &f.intent("effect-march", "5.00")),
        ("reserve", &f.intent("effect-hold", "3.00")),
        ("post", &april),
    ] {
        ok(
            &f.book,
            &[
                verb,
                "--intent",
                intent,
                "--evidence",
                &f.evidence,
                "--draft",
                "effects",
                "--as",
                "preparer",
            ],
        );
    }
    let show = ["draft", "show", "effects", "--as", "controller"];
    let before = PERIODS.map(|period| closing_balances(&f.book, period));
    let shown = ok(&f.book, &show);
    assert_eq!(get(&shown, "effects_not_shown"), &Json::Null);
    let effects = list(&shown, "effects");
    assert_eq!(
        effects
            .iter()
            .map(|effect| text(effect, "period"))
            .collect::<Vec<_>>(),
        PERIODS
    );
    let screen = human(&f.book, &show);
    assert!(
        screen.contains("before=80.00 USD  change=12.00 USD  after=92.00 USD"),
        "April closes after both months' entries:\n{screen}"
    );
    assert!(screen.contains("reserved: before="), "{screen}");

    ok(
        &f.book,
        &[
            "draft",
            "promote",
            "effects",
            "--expect-source",
            text(&shown, "source_digest"),
            "--as",
            "controller",
            "--yes",
        ],
    );
    for ((period, effect), before) in PERIODS.iter().zip(effects).zip(&before) {
        let after = closing_balances(&f.book, period);
        let rows = list(effect, "rows");
        let changed: Vec<&String> = after
            .keys()
            .filter(|code| before.get(*code) != after.get(*code))
            .collect();
        assert_eq!(
            rows.iter().map(|row| text(row, "code")).collect::<Vec<_>>(),
            changed,
            "{period}: every changed account is shown and no other"
        );
        for row in rows {
            let of = |side: &str| {
                ["debits", "credits", "debits_pending", "credits_pending"]
                    .map(|part| text(row, &format!("{side}_{part}")).to_string())
            };
            assert_eq!(&of("trunk"), &before[text(row, "code")], "{period} before");
            assert_eq!(&of("draft"), &after[text(row, "code")], "{period} after");
        }
    }
    // Once promoted there is nothing left to approve.
    let closed = ok(&f.book, &show);
    assert_eq!(get(&closed, "effects"), &Json::Null);
    assert_eq!(get(&closed, "source_digest"), &Json::Null);
    assert_eq!(list(&closed, "promoted_entries").len(), 3);
    assert!(!human(&f.book, &show).contains("promote:"));
}

/// fa-r8zg.43: a plan that trunk has overtaken is flagged first; it is never
/// shown as a draft without effect, and no digest to promote it is offered.
#[test]
fn a_draft_that_no_longer_applies_is_flagged_and_offers_no_digest() {
    let f = Fixture::with_chart(
        r#"{"accounts":[{"code":"1000","name":"Capped cash","type":"Asset","unit":"USD","upper_bound":"100.00"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&f.book, &["draft", "new", "late", "--as", "preparer"]);
    let planned = f.intent("late-plan", "50.00");
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &planned,
            "--evidence",
            &f.evidence,
            "--draft",
            "late",
            "--as",
            "preparer",
        ],
    );
    let overtaking = f.intent("overtaking", "80.00");
    ok(
        &f.book,
        &["post", "--intent", &overtaking, "--evidence", &f.evidence],
    );
    let show = ["draft", "show", "late", "--as", "controller"];
    let shown = ok(&f.book, &show);
    assert_eq!(attention_kinds(&shown), ["NoLongerApplies"]);
    assert_eq!(get(&shown, "effects"), &Json::Null);
    assert!(text(&shown, "effects_not_shown").contains("no longer applies"));
    for digest in ["source_digest", "source_known_at", "entries_only_digest"] {
        assert_eq!(get(&shown, digest), &Json::Null, "{digest}");
    }
    let screen = human(&f.book, &show);
    assert!(
        screen.lines().nth(1).unwrap().starts_with("ATTENTION: "),
        "{screen}"
    );
    assert!(!screen.contains("promote:"), "{screen}");
}

/// fa-r8zg.43: a long draft is shown in pages that say what they leave out.
#[test]
fn draft_show_pages_name_what_they_leave_out() {
    let f = Fixture::new();
    ok(&f.book, &["draft", "new", "z's pages"]);
    for n in 1..=3 {
        let intent = f.intent(&format!("page-{n}"), &format!("{n}.25"));
        ok(
            &f.book,
            &[
                "post",
                "--intent",
                &intent,
                "--evidence",
                &f.evidence,
                "--draft",
                "z's pages",
            ],
        );
    }
    let page = |flags: &[&str]| {
        let args = [&["draft", "show", "z's pages"], flags].concat();
        let shown = ok(&f.book, &args);
        assert_eq!(integer(get(&shown, "draft"), "intents"), 3);
        assert_eq!(integer(&shown, "legs"), 6, "legs count the whole draft");
        let keys: Vec<String> = list(&shown, "intents")
            .iter()
            .map(|intent| {
                let legs = list(get(intent, "content"), "legs");
                text(&legs[0], "amount").to_string()
            })
            .collect();
        (keys, get(&shown, "next_offset").clone())
    };
    let all = ["1.25 USD", "2.25 USD", "3.25 USD"].map(str::to_string);
    assert_eq!(page(&[]), (all.to_vec(), Json::Null));
    assert_eq!(page(&["--all"]), (all.to_vec(), Json::Null));
    assert_eq!(page(&["--limit", "2"]), (all[..2].to_vec(), Json::Int(2)));
    assert_eq!(
        page(&["--limit", "2", "--offset", "2"]),
        (all[2..].to_vec(), Json::Null)
    );
    let screen = human(&f.book, &["draft", "show", "z's pages", "--limit", "2"]);
    assert!(
        screen.contains("1 of 3 planned entries not shown: fa draft show --offset 2 'z'\\''s pages', or fa draft show --all 'z'\\''s pages'"),
        "{screen}"
    );
    for wrong in [
        &["draft", "show", "z's pages", "--all", "--limit", "2"][..],
        &["draft", "show", "z's pages", "--limit", "0"],
        &["draft", "show", "z's pages", "--offset", "3"],
        &["draft", "list", "--all"],
    ] {
        let (code, refused) = run(&f.book, wrong, None);
        assert_eq!(code, 2, "{wrong:?}: {}", refused.render());
    }
}

/// fa-r8zg.43: approving a saved review shows the entry it approves; a bare
/// digest is still accepted, but says that nobody was shown its content.
#[test]
fn an_approval_shows_the_reviewed_entry_or_says_its_content_was_not_shown() {
    let f = Fixture::new();
    let review = f.dir.join("sale.review");
    let review = review.to_str().unwrap();
    let intent = f.intent("reviewed-sale", "41.37");
    let saved = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &f.evidence,
            "--review-out",
            review,
        ],
    );
    let key = signing_key(&f.book, "controller");
    // The approver can read it first: this records nothing.
    let before = head(&f.book);
    let first_read = [
        "approve",
        "--review",
        review,
        "--digest",
        text(&saved, "review_digest"),
        "--prepare-signature",
        "--as",
        "controller",
    ];
    let request = ok(&f.book, &first_read);
    assert_eq!(text(&request, "event"), "approval_signing_request");
    let screen = human(&f.book, &first_read);
    assert!(screen.contains("1000 \"Cash\"  41.37 USD"), "{screen}");
    assert_eq!(head(&f.book), before);
    let approved = ok(
        &f.book,
        &[
            "approve",
            "--review",
            review,
            "--digest",
            text(&saved, "review_digest"),
            "--as",
            "controller",
            "--sign-key",
            &key,
        ],
    );
    let content = get(&approved, "content");
    assert_eq!(get(&request, "content"), content);
    let legs = list(content, "legs");
    assert_eq!(
        legs.iter()
            .map(|leg| (text(leg, "account"), text(leg, "amount")))
            .collect::<Vec<_>>(),
        [("1000", "41.37 USD"), ("4000", "41.37 USD")]
    );
    assert_eq!(list(content, "documents").len(), 1);
    assert_eq!(envelope_warnings(&approved), Vec::<&str>::new());

    // Someone else: the same approver's second approval, given under another
    // capability, is a conflict.
    let key = signing_key(&f.book, "second-controller");
    let blind = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&saved, "proposal_digest"),
            "--as",
            "second-controller",
            "--sign-key",
            &key,
        ],
    );
    assert_ne!(
        text(&blind, "approval_vid"),
        text(&approved, "approval_vid")
    );
    assert_eq!(get(&blind, "content"), &Json::Null);
    let [warning] = envelope_warnings(&blind)[..] else {
        panic!("one warning: {}", blind.render());
    };
    assert!(warning.contains("its content was not shown"), "{warning}");
    assert!(warning.contains("--prepare-signature"), "{warning}");
}

#[test]
fn void_dry_run_keeps_the_hold_until_the_exact_plan_is_committed() {
    let f = Fixture::new();
    let hold = f.intent("hold", "5.00");
    let held = ok(
        &f.book,
        &["reserve", "--intent", &hold, "--evidence", &f.evidence],
    );
    let void = write(
        &f.dir,
        "void.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"void","resolves":"{}","disposition":"voids"}}"#,
            text(&held, "vid"),
        ),
    );
    let before = head(&f.book);
    let before_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let (code, error) = run(&f.book, &["resolve", "--intent", &void], None);
    assert_eq!(code, 7);
    assert_eq!(text(&error, "refusal_id"), "FA-REF-007");
    let planned = ok(&f.book, &["resolve", "--intent", &void, "--dry-run"]);
    assert_eq!(text(&planned, "disposition"), "voids");
    assert_eq!(get(&planned, "legs"), &Json::Arr(Vec::new()));
    assert_eq!(text(&planned, "resolves"), text(&held, "vid"));
    assert_eq!(head(&f.book), before);
    assert_eq!(ok(&f.book, &["tb", "--period", "FY2026-P03"]), before_tb);
    // This launch has the exact same holder, Human profile and operation
    // set as the owner who made the plan. Capability mismatch must not hide
    // a missing independent-confirmation check on the bound entrypoint.
    let authority = LaunchAuthority::new(
        f.book.clone(),
        None,
        "operator",
        LaunchProfile::Preparer,
        &["post"],
    )
    .expect("matching launch authority");
    let commitment: String = authority
        .capability()
        .commitment()
        .expect("capability commitment")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(text(&planned, "capability_commitment"), commitment);
    assert_eq!(
        text(&planned, "principal"),
        format!("{:032x}", authority.principal_vid().0),
    );
    let (code, refused) = commit_bound(&authority, text(&planned, "bytes"));
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-007");
    assert_eq!(get(&refused, "book"), &Json::Null);
    assert_eq!(head(&f.book), before);
    assert_eq!(ok(&f.book, &["tb", "--period", "FY2026-P03"]), before_tb);
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    let after_tb = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    assert!(before_tb.render().contains("5.00 USD"));
    assert!(
        !after_tb.render().contains("5.00 USD"),
        "{}",
        after_tb.render()
    );
    let committed_head = head(&f.book);
    let (code, refused_retry) = commit_bound(&authority, text(&planned, "bytes"));
    assert_eq!(code, 7, "{}", refused_retry.render());
    assert_eq!(text(&refused_retry, "refusal_id"), "FA-REF-007");
    assert_eq!(get(&refused_retry, "book"), &Json::Null);
    assert_eq!(head(&f.book), committed_head);
}

/// fa-87r: the period dates its control, never the caller. `--date` is not
/// a flag of `fa period` (exit 2 before the book is touched), and the
/// journaled controls carry the period law's dates: March opens on its
/// first day and soft-closes and closes on its last.
#[test]
fn period_controls_are_dated_by_their_period_never_by_the_caller() {
    let f = Fixture::new();
    let before = head(&f.book);
    for transition in ["soft-close", "close"] {
        let (code, refused) = run(
            &f.book,
            &[
                "period",
                transition,
                "FY2026-P03",
                "--date",
                "2026-04-15",
                "--yes",
            ],
            None,
        );
        assert_eq!(code, 2, "{}", refused.render());
        assert_eq!(text(&refused, "class"), "usage", "{}", refused.render());
        assert!(
            text(&refused, "message").contains("--date"),
            "{}",
            refused.render()
        );
        assert_eq!(head(&f.book), before, "{transition}: nothing written");
    }
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    let explained = ok(&f.book, &["explain", "period", "FY2026-P03"]);
    let dated: Vec<(&str, &str)> = get(&explained, "transitions")
        .as_arr()
        .expect("transitions")
        .iter()
        .map(|row| (text(row, "to"), text(row, "effective_date")))
        .collect();
    assert_eq!(
        dated,
        vec![
            ("Open", "2026-03-01"),
            ("SoftClosed", "2026-03-31"),
            ("Closed", "2026-03-31"),
        ],
        "{}",
        explained.render()
    );
}

/// fa-cvg: every transition journals a registered reason. A close without
/// `--reason` and an unknown reason name are usage errors (exit 2) naming
/// the registered reasons; an unregistered code reaches the kernel and is
/// refused FA-REF-041 (exit 3); `--reason` with `--plan` is refused because
/// the plan carries the reason its approvals bind. Nothing is written by
/// any refusal, and `explain period` names each recorded reason.
#[test]
fn period_transitions_journal_a_registered_reason() {
    let f = Fixture::new();
    let before = head(&f.book);
    let (code, missing) = run(&f.book, &["period", "close", "FY2026-P03", "--yes"], None);
    assert_eq!(code, 2, "{}", missing.render());
    assert!(
        text(&missing, "fix").contains("Scheduled"),
        "{}",
        missing.render()
    );
    let (code, unknown) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Vibes",
            "--yes",
        ],
        None,
    );
    assert_eq!(code, 2, "{}", unknown.render());
    assert!(
        text(&unknown, "message").contains("Vibes"),
        "{}",
        unknown.render()
    );
    for unregistered in ["0", "4", "99"] {
        let (code, refused) = run(
            &f.book,
            &[
                "period",
                "soft-close",
                "FY2026-P03",
                "--reason",
                unregistered,
            ],
            None,
        );
        assert_eq!(code, 3, "{unregistered}: {}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-041");
    }
    let (code, both) = run(
        &f.book,
        &[
            "period",
            "lock",
            "FY2026-P03",
            "--plan",
            "unused.plan",
            "--reason",
            "Scheduled",
        ],
        None,
    );
    assert_eq!(code, 2, "{}", both.render());
    assert_eq!(head(&f.book), before, "no refusal wrote anything");

    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    // A SoftClosed reopen needs an independent approval of its plan, and the
    // plan carries the reason: the commit gives none.
    let planned = ok(
        &f.book,
        &[
            "period",
            "reopen",
            "FY2026-P03",
            "--to",
            "open",
            "--reason",
            "ErrorCorrection",
            "--dry-run",
        ],
    );
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&planned, "proposal_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    let (code, reopened) = run(
        &f.book,
        &[
            "period",
            "reopen",
            "FY2026-P03",
            "--to",
            "open",
            "--plan",
            "-",
            "--approval",
            text(&approval, "approval_vid"),
        ],
        Some(text(&planned, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", reopened.render());
    // The second soft close of the same Open state needs its own key.
    ok(
        &f.book,
        &[
            "period",
            "soft-close",
            "FY2026-P03",
            "--reason",
            "Reclose",
            "--key",
            "soft-close-after-reopen",
        ],
    );
    let explained = ok(&f.book, &["explain", "period", "FY2026-P03"]);
    let reasons: Vec<(&str, &str)> = get(&explained, "transitions")
        .as_arr()
        .expect("transitions")
        .iter()
        .map(|row| (text(row, "to"), text(row, "reason")))
        .collect();
    assert_eq!(
        reasons,
        vec![
            ("Open", "Scheduled"),
            ("SoftClosed", "Scheduled"),
            ("Open", "ErrorCorrection"),
            ("SoftClosed", "Reclose"),
        ],
        "{}",
        explained.render()
    );
}

/// fa-cvg parts 1 and 2 at the CLI: a zero leg moves nothing and is never
/// a journaled fact (FA-REF-100, a structure defect, exit 2), and a manual
/// reversal cannot cite ScheduledAccrualReversal, the kernel's own scheduled
/// reason (FA-REF-054, exit 3). Neither writes anything.
#[test]
fn zero_legs_and_a_manual_scheduled_reversal_reason_are_refused() {
    let f = Fixture::new();
    let before = head(&f.book);
    let (code, zero) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("zero-legs", "0.00"),
            "--evidence",
            &f.evidence,
        ],
        None,
    );
    assert_eq!(code, 2, "{}", zero.render());
    assert_eq!(text(&zero, "refusal_id"), "FA-REF-100", "{}", zero.render());
    assert!(
        text(&zero, "message").contains("positive"),
        "{}",
        zero.render()
    );
    assert_eq!(head(&f.book), before, "a zero leg writes nothing");

    let original = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("scheduled-reason-target", "10.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let posted = head(&f.book);
    let (code, refused) = run(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "ScheduledAccrualReversal",
        ],
        None,
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(
        text(&refused, "refusal_id"),
        "FA-REF-054",
        "{}",
        refused.render()
    );
    assert_eq!(head(&f.book), posted, "the refused reversal writes nothing");
}

#[test]
fn inline_period_plan_survives_independent_approval_and_exact_stdin_commit() {
    let f = Fixture::new();
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "period",
            "lock",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
    );
    assert_eq!(text(&planned, "event"), "period_plan");
    assert_eq!(text(&planned, "scope"), "period-transition-proposal");
    assert_eq!(text(&planned, "from"), "Closed");
    assert_eq!(text(&planned, "to"), "Locked");
    assert_eq!(get(&planned, "certificate"), &Json::Null);
    assert_eq!(head(&f.book), before);
    let encoded = text(&planned, "bytes");
    let bytes: Vec<u8> = encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let decoded =
        fa_journal::TransitionPlan::decode(&bytes).expect("existing canonical period format");
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.period_code, "FY2026-P03");
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&planned, "proposal_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    let (code, committed) = run(
        &f.book,
        &[
            "period",
            "lock",
            "FY2026-P03",
            "--plan",
            "-",
            "--approval",
            text(&approval, "approval_vid"),
        ],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(text(&committed, "event"), "period_transitioned");
    assert_eq!(text(&committed, "to"), "Locked");
    let stored = ok(
        &f.book,
        &["entry", "show", text(&committed, "control_entry")],
    );
    assert_eq!(
        text(&stored, "proposal_digest"),
        text(&planned, "proposal_digest")
    );
    let committed_head = head(&f.book);
    let (code, retried) = run(
        &f.book,
        &[
            "period",
            "lock",
            "FY2026-P03",
            "--plan",
            "-",
            "--approval",
            text(&approval, "approval_vid"),
        ],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 0, "{}", retried.render());
    assert_eq!(text(&retried, "event"), "recorded");
    assert_eq!(text(&retried, "vid"), text(&committed, "control_entry"));
    assert_eq!(
        integer(&retried, "recorded_at"),
        integer(&committed, "recorded_at")
    );
    assert_eq!(head(&f.book), committed_head);
}

#[test]
fn period_plan_refuses_tamper_foreign_book_and_stale_state_after_process_reopen() {
    let f = Fixture::new();
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
    );
    assert_eq!(head(&f.book), before);
    let encoded = text(&planned, "bytes");
    let bytes: Vec<u8> = encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let mut tampered = fa_journal::TransitionPlan::decode(&bytes).unwrap();
    let last = tampered
        .idempotency_key
        .last_mut()
        .expect("period transition plan key is non-empty");
    *last = if *last == b'0' { b'1' } else { b'0' };
    let tampered = tampered.encode().unwrap();
    let args = ["period", "close", "FY2026-P03", "--plan", "-"];
    let (code, refused) = run(&f.book, &args, Some(&tampered));
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), before);

    let other = Fixture::new();
    let other_before = head(&other.book);
    let (code, refused) = run(&other.book, &args, Some(&bytes));
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&other.book), other_before);

    // The reviewed Open -> Closed proposal cannot silently become a
    // SoftClosed -> Closed proposal, even when neither requires approval.
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    let moved = head(&f.book);
    let (code, refused) = run(&f.book, &args, Some(encoded.as_bytes()));
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), moved);

    let fresh = ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
    );
    let (code, committed) = run(&f.book, &args, Some(text(&fresh, "bytes").as_bytes()));
    assert_eq!(code, 0, "{}", committed.render());
    let stored = ok(
        &f.book,
        &["entry", "show", text(&committed, "control_entry")],
    );
    assert_eq!(
        text(&stored, "proposal_digest"),
        text(&fresh, "proposal_digest")
    );
    let committed_head = head(&f.book);
    let (code, retried) = run(&f.book, &args, Some(text(&fresh, "bytes").as_bytes()));
    assert_eq!(code, 0, "{}", retried.render());
    assert_eq!(text(&retried, "event"), "recorded");
    assert_eq!(text(&retried, "vid"), text(&committed, "control_entry"));
    assert_eq!(head(&f.book), committed_head);
}

#[test]
fn period_dry_run_refuses_contradictory_plan_approval_and_plan_out_flags() {
    let f = Fixture::new();
    let before = head(&f.book);
    let planned = ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
    );
    assert_eq!(text(&planned, "event"), "period_plan");
    assert_eq!(head(&f.book), before);
    let encoded = text(&planned, "bytes");

    // Combining --dry-run with --plan must be a usage refusal (exit 2) before
    // opening the book, never an internal error (exit 5) from missing --reason.
    let (code, err_plan) = run(
        &f.book,
        &["period", "close", "FY2026-P03", "--plan", "-", "--dry-run"],
        Some(encoded.as_bytes()),
    );
    assert_eq!(code, 2, "{}", err_plan.render());
    assert!(
        err_plan
            .render()
            .contains("cannot be combined with --plan-out, --plan, or --approval"),
        "{}",
        err_plan.render()
    );
    assert!(
        matches!(err_plan.get("book"), None | Some(Json::Null)),
        "{}",
        err_plan.render()
    );
    assert_eq!(head(&f.book), before);

    // Combining --dry-run with --approval must refuse before opening the book
    // rather than silently ignoring the supplied approval (unconfirmed is gated
    // by FA-REF-007; once confirmed with --yes, the flag conflict refuses exit 2).
    let (code, err_approval_unconfirmed) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
            "--approval",
            "00000000000000000000000000000001",
        ],
        None,
    );
    assert_eq!(code, 7, "{}", err_approval_unconfirmed.render());
    assert!(
        matches!(
            err_approval_unconfirmed.get("book"),
            None | Some(Json::Null)
        ),
        "{}",
        err_approval_unconfirmed.render()
    );
    assert_eq!(head(&f.book), before);

    let (code, err_approval) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
            "--approval",
            "00000000000000000000000000000001",
            "--yes",
        ],
        None,
    );
    assert_eq!(code, 2, "{}", err_approval.render());
    assert!(
        err_approval
            .render()
            .contains("cannot be combined with --plan-out, --plan, or --approval"),
        "{}",
        err_approval.render()
    );
    assert!(
        matches!(err_approval.get("book"), None | Some(Json::Null)),
        "{}",
        err_approval.render()
    );
    assert_eq!(head(&f.book), before);

    // Combining --dry-run with --plan-out must refuse before opening the book
    // rather than silently skipping creation of the requested output file.
    let plan_file = f.dir.join("never-written.period-plan");
    let plan_path = plan_file.to_str().unwrap();
    let (code, err_plan_out) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
            "--plan-out",
            plan_path,
        ],
        None,
    );
    assert_eq!(code, 2, "{}", err_plan_out.render());
    assert!(
        err_plan_out
            .render()
            .contains("cannot be combined with --plan-out, --plan, or --approval"),
        "{}",
        err_plan_out.render()
    );
    assert!(
        matches!(err_plan_out.get("book"), None | Some(Json::Null)),
        "{}",
        err_plan_out.render()
    );
    assert!(
        !plan_file.exists(),
        "--dry-run --plan-out must not create {}",
        plan_file.display()
    );
    assert_eq!(head(&f.book), before);
}

#[test]
fn certification_preserves_plans_and_requires_read_and_produce() {
    let f = Fixture::new();
    let intent_a = f.intent("plan-across-certify", "15.00");
    let before = head(&f.book);
    let planned_a = f.plan(&intent_a);
    assert_eq!(integer(&planned_a, "snapshot_seq"), before);

    // Certifying a trial balance retains a ReportCertificate and advances raw
    // known_at, but leaves the accounting frontier unchanged (fa-1nx).
    let (code, certified_tb) = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args(["tb", "--period", "FY2026-P03", "--certify", "--json"])
        .env_remove("FA_BOOK")
        .output()
        .map(|o| {
            (
                o.status.code().unwrap_or(-1),
                String::from_utf8(o.stdout).unwrap(),
            )
        })
        .unwrap();
    assert_eq!(code, 0, "{certified_tb}");
    assert_eq!(certified_tb.lines().count(), 2, "{certified_tb}");
    let after_cert = head(&f.book);
    assert_eq!(after_cert, before + 1);

    // Retaining a certificate requires both operations, even on an exact retry.
    let certify_argv = ["tb", "--period", "FY2026-P03", "--certify", "--json"].map(str::to_string);
    for operations in [&["produce"][..], &["read"][..]] {
        let insufficient_authority = LaunchAuthority::new(
            f.book.clone(),
            None,
            "operator",
            LaunchProfile::Preparer,
            operations,
        )
        .expect("single-operation launch authority");
        let (code, certify_out) = fa_with_authority(
            &certify_argv,
            Files {
                cwd: None,
                stdin: Stdin::Process,
            },
            &insufficient_authority,
            true,
        );
        assert_eq!(code, 7, "{operations:?}: {certify_out:?}");
        let refused_cert = json::parse(certify_out.stdout.trim()).expect("refusal json");
        assert_eq!(text(&refused_cert, "refusal_id"), "FA-REF-011");
        assert_eq!(head(&f.book), after_cert);
    }

    // The outstanding plan still commits and its exact retry succeeds.
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned_a, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(get(&committed, "already_recorded"), &Json::Bool(false));
    assert_eq!(integer(&committed, "recorded_at"), after_cert + 1);

    let (code, retried) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned_a, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", retried.render());
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(integer(&retried, "recorded_at"), after_cert + 1);

    // An actual accounting posting between plan and commit still invalidates (FA-REF-034).
    let intent_b = f.intent("plan-stale-after-post", "20.00");
    let planned_b = f.plan(&intent_b);
    let intent_other = f.intent("intervening-post", "3.00");
    ok(
        &f.book,
        &["post", "--intent", &intent_other, "--evidence", &f.evidence],
    );
    let (code, refused) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&planned_b, "bytes").as_bytes()),
    );
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
}

#[test]
fn period_plan_out_never_overwrites_existing_files_or_book_keys() {
    let f = Fixture::new();
    let before = head(&f.book);
    let book_keys = f.book.join("book.keys");
    let keys_before = std::fs::read(&book_keys).expect("read book.keys before");
    let keys_digest_before = fa_model::domain_digest(b"fa:test:file", &[&keys_before]);

    let existing_path = write(&f.dir, "existing-period.plan", "DO NOT TRUNCATE ME");
    let existing_before = std::fs::read(&existing_path).expect("read existing file");
    let existing_digest_before = fa_model::domain_digest(b"fa:test:file", &[&existing_before]);

    for target in [
        book_keys.display().to_string(),
        existing_path.clone(),
        "-".to_string(),
    ] {
        let (code, error) = run(
            &f.book,
            &[
                "period",
                "close",
                "FY2026-P03",
                "--reason",
                "Scheduled",
                "--plan-out",
                &target,
            ],
            None,
        );
        assert_eq!(code, 2, "target={target}: {}", error.render());
        assert_eq!(get(&error, "refusal_id"), &Json::Null);
        assert_eq!(text(&error, "class"), "usage");
        if target != "-" {
            assert!(
                text(&error, "message").contains(&target),
                "message must name {target}: {}",
                error.render()
            );
        }
        assert_eq!(head(&f.book), before);
    }

    let keys_after = std::fs::read(&book_keys).expect("read book.keys after");
    assert_eq!(
        fa_model::domain_digest(b"fa:test:file", &[&keys_after]),
        keys_digest_before,
        "book.keys must remain byte-identical"
    );
    let existing_after = std::fs::read(&existing_path).expect("read existing after");
    assert_eq!(
        fa_model::domain_digest(b"fa:test:file", &[&existing_after]),
        existing_digest_before,
        "existing artifact must remain byte-identical"
    );

    // Writing to a genuinely new path succeeds with mode 0600, and a second call refuses.
    let fresh = f.dir.join("fresh-period.plan");
    let fresh_str = fresh.display().to_string();
    let planned = ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--plan-out",
            &fresh_str,
        ],
    );
    assert_eq!(text(&planned, "event"), "period_planned");
    let fresh_bytes = std::fs::read(&fresh).expect("read fresh period plan");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let (code, error) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--plan-out",
            &fresh_str,
        ],
        None,
    );
    assert_eq!(code, 2, "{}", error.render());
    assert_eq!(
        std::fs::read(&fresh).expect("fresh plan preserved"),
        fresh_bytes
    );
}

/// The kinds of a plan's dry-run warnings, in order.
fn warning_kinds(plan: &Json) -> Vec<&str> {
    get(plan, "warnings")
        .as_arr()
        .expect("warnings")
        .iter()
        .map(|warning| text(warning, "kind"))
        .collect()
}

/// The envelope's warnings beside the data.
fn envelope_warnings(line: &Json) -> Vec<&str> {
    line.get("warnings")
        .and_then(Json::as_arr)
        .expect("envelope warnings")
        .iter()
        .map(|warning| warning.as_str().expect("warning text"))
        .collect()
}

/// Dry-run warnings (plan §5.1, fa-d5un) name what journal-entry testing
/// would flag about the planned entry, read at the plan's snapshot. They are
/// data: they never refuse, and a warned plan commits.
#[test]
fn dry_run_warnings_name_what_journal_entry_testing_would_flag() {
    let f = Fixture::new();
    let legs = |amount: &str| {
        format!(
            r#"[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]"#
        )
    };
    // A plain amount draws no warning, every check ran, and all three threshold
    // decision cards emit with pinned `registry_default` fallbacks.
    let plain = f.plan(&f.intent("plain", "125.37"));
    assert!(warning_kinds(&plain).is_empty(), "{}", plain.render());
    assert_eq!(get(&plain, "unchecked"), &Json::Arr(Vec::new()));
    assert!(envelope_warnings(&plain).is_empty(), "{}", plain.render());
    let cards = get(&plain, "decision_cards").as_arr().unwrap();
    let card_procs: Vec<&str> = cards.iter().map(|c| text(c, "procedure")).collect();
    assert_eq!(
        card_procs,
        [
            "jet.round_amounts",
            "duplicates.same_same_different",
            "jet.unusual_preparers"
        ]
    );
    for card in cards {
        assert_eq!(text(card, "chosen_action"), "registry_default");
        assert_eq!(text(card, "fallback_action"), "registry_default");
        assert_eq!(text(card, "policy_epoch").len(), 64);
        assert_eq!(text(card, "digest").len(), 64);
    }
    let plain_replay = f.plan(&f.intent("plain", "125.37"));
    assert_eq!(
        get(&plain, "decision_cards"),
        get(&plain_replay, "decision_cards"),
        "threshold decision cards must replay identically"
    );

    // RoundAmount: both legs are whole multiples of 1,000.00 USD
    // (jet.round_amounts' registered round_power 3).
    let round = f.plan(&f.intent("round", "2000.00"));
    assert_eq!(warning_kinds(&round), ["RoundAmount"]);
    let warning = &get(&round, "warnings").as_arr().unwrap()[0];
    assert_eq!(
        get(warning, "legs"),
        &Json::Arr(vec![Json::Int(0), Json::Int(1)])
    );
    assert!(text(warning, "message").contains("jet.round_amounts"));
    assert!(
        envelope_warnings(&round)
            .iter()
            .any(|w| w.starts_with("RoundAmount: ")),
        "{}",
        round.render()
    );
    // A warning never refuses: the warned plan commits.
    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&round, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    // A derived entry is not judged: reversing the round entry draws none.
    let reversal = ok(
        &f.book,
        &[
            "reverse",
            text(&committed, "vid"),
            "--reason",
            "WrongAmount",
            "--dry-run",
        ],
    );
    assert!(warning_kinds(&reversal).is_empty(), "{}", reversal.render());

    // PossibleDuplicate: the same legs, recorded under another key.
    let first = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("first", "125.37"),
            "--evidence",
            &f.evidence,
        ],
    );
    let first_vid = text(&first, "vid").to_string();
    let again = f.plan(&f.intent("again", "125.37"));
    assert_eq!(warning_kinds(&again), ["PossibleDuplicate"]);
    let warning = &get(&again, "warnings").as_arr().unwrap()[0];
    assert_eq!(
        get(warning, "entries"),
        &Json::Arr(vec![Json::Str(first_vid.clone())])
    );
    assert!(text(warning, "message").contains(&first_vid));
    // A session whose token does not read the book is never shown the
    // earlier entry, and the plan says the check did not run. (The embedded
    // posture's operator reads as the owner.)
    let token = f.dir.join("post-only.token").display().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "post-only-planner",
            "--profile",
            "human",
            "--op",
            "post",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--out",
            &token,
        ],
    );
    // A token-bound session reads no host path outside a launch files root,
    // so the intent travels on stdin.
    let narrow_intent = std::fs::read(f.intent("narrow", "125.37")).expect("narrow intent");
    let (code, narrow) = run(
        &f.book,
        &[
            "--token",
            &token,
            "post",
            "--intent",
            "-",
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
        Some(&narrow_intent),
    );
    assert_eq!(code, 0, "{}", narrow.render());
    assert!(warning_kinds(&narrow).is_empty(), "{}", narrow.render());
    let unchecked = get(&narrow, "unchecked").as_arr().unwrap();
    let unchecked_kinds: Vec<&str> = unchecked.iter().map(|u| text(u, "kind")).collect();
    assert_eq!(
        unchecked_kinds,
        ["PossibleDuplicate", "UnusualAccount"],
        "{}",
        narrow.render()
    );
    assert!(
        envelope_warnings(&narrow)
            .iter()
            .any(|w| w.starts_with("PossibleDuplicate not checked: ")),
        "{}",
        narrow.render()
    );
    assert!(
        envelope_warnings(&narrow)
            .iter()
            .any(|w| w.starts_with("UnusualAccount not checked: ")),
        "{}",
        narrow.render()
    );
    // Planted: another amount is no duplicate.
    assert!(warning_kinds(&f.plan(&f.intent("other", "125.38"))).is_empty());
    // The registered 30-day window holds across a period boundary: 30 days
    // after the first is a duplicate, 31 days is not.
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    let dated = |key: &str, date: &str| {
        write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":{}}}"#,
                legs("125.37")
            ),
        )
    };
    assert_eq!(
        warning_kinds(&f.plan(&dated("edge", "2026-04-09"))),
        ["PossibleDuplicate"]
    );
    assert!(warning_kinds(&f.plan(&dated("beyond", "2026-04-10"))).is_empty());
    // A reversed entry is no longer a duplicate.
    let reversal = ok(&f.book, &["reverse", &first_vid, "--reason", "Duplicate"]);
    assert!(warning_kinds(&f.plan(&f.intent("again", "125.37"))).is_empty());
    // Reversing that reversal reinstates the first entry, and the warning.
    ok(
        &f.book,
        &[
            "reverse",
            text(&reversal, "vid"),
            "--reason",
            "DataEntryError",
        ],
    );
    let reinstated = f.plan(&f.intent("again", "125.37"));
    assert_eq!(warning_kinds(&reinstated), ["PossibleDuplicate"]);
    assert_eq!(
        get(
            &get(&reinstated, "warnings").as_arr().unwrap()[0],
            "entries"
        ),
        &Json::Arr(vec![Json::Str(first_vid.clone())])
    );

    // CutoffDrift: the document date lies outside the entry's period.
    let documented = |key: &str, date: &str| {
        write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-12","document_date":"{date}","idempotency_key":"{key}","legs":{}}}"#,
                legs("77.10")
            ),
        )
    };
    let drift = f.plan(&documented("drift", "2026-02-27"));
    assert_eq!(warning_kinds(&drift), ["CutoffDrift"]);
    let message = text(&get(&drift, "warnings").as_arr().unwrap()[0], "message");
    assert!(
        message.contains("2026-02-27") && message.contains("FY2026-P03"),
        "{message}"
    );
    assert!(warning_kinds(&f.plan(&documented("in-period", "2026-03-01"))).is_empty());
    // The entry records its document date, and fa entry show reads it back.
    let (code, recorded) = run(
        &f.book,
        &["commit", "--plan", "-"],
        Some(text(&drift, "bytes").as_bytes()),
    );
    assert_eq!(code, 0, "{}", recorded.render());
    let shown = ok(&f.book, &["entry", "show", text(&recorded, "vid")]);
    assert_eq!(text(&shown, "document_date"), "2026-02-27");
    let undated = ok(&f.book, &["entry", "show", &first_vid]);
    assert_eq!(get(&undated, "document_date"), &Json::Null);
    // A document date is a YYYY-MM-DD string: anything else is a usage error
    // before any plan.
    let malformed = write(
        &f.dir,
        "malformed.json",
        &format!(
            r#"{{"effective_date":"2026-03-12","document_date":20260227,"idempotency_key":"malformed","legs":{}}}"#,
            legs("77.10")
        ),
    );
    let (code, error) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &malformed,
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
        None,
    );
    assert_eq!(code, 2, "{}", error.render());

    // SoftClosedPeriod: an Adjusting entry after the period's soft close.
    ok(&f.book, &["period", "soft-close", "FY2026-P03"]);
    let adjusting = write(
        &f.dir,
        "adjusting.json",
        &format!(
            r#"{{"class":"Adjusting","effective_date":"2026-03-20","idempotency_key":"late","legs":{}}}"#,
            legs("33.33")
        ),
    );
    assert_eq!(warning_kinds(&f.plan(&adjusting)), ["SoftClosedPeriod"]);

    // UnusualAccount: operator has established history on 1000/4000 (2+ live
    // postings); a first-time preparer (`novice_clerk`) planning on those
    // accounts in open FY2026-P04 triggers UnusualAccount, while operator does not.
    let p04_novel = write(
        &f.dir,
        "p04-novel.json",
        &format!(
            r#"{{"effective_date":"2026-04-02","idempotency_key":"p04-novel","legs":{}}}"#,
            legs("88.19")
        ),
    );
    assert!(warning_kinds(&f.plan(&p04_novel)).is_empty());
    let (code, novice_plan) = run(
        &f.book,
        &[
            "post",
            "--intent",
            &p04_novel,
            "--evidence",
            &f.evidence,
            "--as",
            "novice_clerk",
            "--dry-run",
        ],
        None,
    );
    assert_eq!(code, 0, "{}", novice_plan.render());
    assert_eq!(warning_kinds(&novice_plan), ["UnusualAccount"]);
    let ua_warn = &get(&novice_plan, "warnings").as_arr().unwrap()[0];
    assert_eq!(
        get(ua_warn, "legs"),
        &Json::Arr(vec![Json::Int(0), Json::Int(1)])
    );
    assert!(text(ua_warn, "message").contains("jet.unusual_preparers"));

    // Agent PossibleDuplicate refusal (FA-REF-213) without `--allow-duplicate <reason>`,
    // and explicit opt-in admitting the posting without changing committed amounts.
    let agent_tok = f.dir.join("dup-agent.tok").display().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "dup-agent",
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--book-scope",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
            "--out",
            &agent_tok,
        ],
    );
    let (code, opened) = run(
        &f.book,
        &["--token", &agent_tok, "draft", "new", "dup-draft"],
        None,
    );
    assert_eq!(code, 0, "{}", opened.render());

    // Duplicate of `first` (125.37 USD, effective 2026-04-01 <= 30 days after 2026-03-10).
    let dup_intent_body = format!(
        r#"{{"effective_date":"2026-04-01","idempotency_key":"agent-dup-1","legs":{}}}"#,
        legs("125.37")
    );
    let (code, refused_dup) = run(
        &f.book,
        &[
            "--token",
            &agent_tok,
            "post",
            "--intent",
            "-",
            "--draft",
            "dup-draft",
            "--evidence",
            &f.evidence,
        ],
        Some(dup_intent_body.as_bytes()),
    );
    assert_eq!(code, 3, "{}", refused_dup.render());
    assert_eq!(text(&refused_dup, "refusal_id"), "FA-REF-213");
    assert!(
        text(&refused_dup, "message").contains(&first_vid),
        "{}",
        refused_dup.render()
    );
    assert!(
        text(&refused_dup, "fix").contains("--allow-duplicate"),
        "{}",
        refused_dup.render()
    );

    // Empty `--allow-duplicate ""` refuses as exit 2 usage error.
    let (code, bad_opt) = run(
        &f.book,
        &[
            "--token",
            &agent_tok,
            "post",
            "--intent",
            "-",
            "--draft",
            "dup-draft",
            "--evidence",
            &f.evidence,
            "--allow-duplicate",
            "   ",
        ],
        Some(dup_intent_body.as_bytes()),
    );
    assert_eq!(code, 2, "{}", bad_opt.render());

    // Explicit `--allow-duplicate <reason>` admits the Agent draft posting, and
    // the answer still names the entry it resembles.
    let (code, admitted_dup) = run(
        &f.book,
        &[
            "--token",
            &agent_tok,
            "post",
            "--intent",
            "-",
            "--draft",
            "dup-draft",
            "--evidence",
            &f.evidence,
            "--allow-duplicate",
            "Distinct second customer order in April",
        ],
        Some(dup_intent_body.as_bytes()),
    );
    assert_eq!(code, 0, "{}", admitted_dup.render());
    for expected in ["PossibleDuplicate opt-in recorded", first_vid.as_str()] {
        assert!(
            envelope_warnings(&admitted_dup)
                .iter()
                .any(|w| w.contains(expected)),
            "{}",
            admitted_dup.render()
        );
    }
}

fn scan_truncating_writes(source: &str) -> Vec<(usize, String)> {
    let non_test = source.split("#[cfg(test)]").next().unwrap_or(source);
    let mut hits = Vec::new();
    for (idx, line) in non_test.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.contains("fs::write(")
            || trimmed.contains("File::create(")
            || trimmed.contains(".truncate(true)")
        {
            hits.push((idx + 1, trimmed.to_string()));
        }
    }
    hits
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).expect("read src dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
            && path.file_name().and_then(|s| s.to_str()) != Some("tests.rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn no_truncating_output_writes_in_surface_or_facade_crates() {
    // Prove the scanner catches the historical bug from fa-n8wm.
    let planted = "let target = ctx.files.resolve(path);\nstd::fs::write(&target, bytes).map_err(|e| BookError::Io(target.clone(), e))?;";
    assert_eq!(
        scan_truncating_writes(planted).len(),
        1,
        "tripwire must detect std::fs::write"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    for rel in [
        "crates/fa-cli/src",
        "crates/fad/src",
        "crates/fa-mcp/src",
        "crates/fa/src",
    ] {
        collect_rs_files(&root.join(rel), &mut files);
    }
    files.sort();
    assert!(!files.is_empty());
    let mut violations = Vec::new();
    for file in files {
        let content = std::fs::read_to_string(&file).expect("read source file");
        for (line, text) in scan_truncating_writes(&content) {
            violations.push(format!("{}:{line}: {text}", file.display()));
        }
    }
    assert!(
        violations.is_empty(),
        "truncating file writes found in surface/facade crates:\n{}",
        violations.join("\n")
    );
}

#[test]
fn confirm_plan_verifies_exact_certificate_digest_for_post_replacement_batch_and_period() {
    let f = Fixture::new();
    let wrong_digest = "0".repeat(64);
    let malformed = "not-a-64-hex-digest";

    // 1. PostPlan: malformed -> exit 2; wrong digest -> exit 7 FA-REF-007 zero writes;
    //    exact digest -> commits plan_committed.
    let sale_intent = f.intent("confirm-sale", "15.00");
    let sale_plan = f.plan(&sale_intent);
    let sale_bytes = text(&sale_plan, "bytes").to_string();
    let sale_cert = text(&sale_plan, "certificate_digest").to_string();
    let before = head(&f.book);

    let (code, bad_fmt) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", malformed],
        Some(sale_bytes.as_bytes()),
    );
    assert_eq!(code, 2, "{}", bad_fmt.render());
    assert_eq!(head(&f.book), before);

    let (code, mismatch) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &wrong_digest],
        Some(sale_bytes.as_bytes()),
    );
    assert_eq!(code, 7, "{}", mismatch.render());
    assert_eq!(text(&mismatch, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before);

    let (code, committed) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &sale_cert],
        Some(sale_bytes.as_bytes()),
    );
    assert_eq!(code, 0, "{}", committed.render());
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(text(&committed, "certificate_digest"), sale_cert);
    let sale_vid = text(&committed, "vid").to_string();

    // 2. ReplacementPlan: wrong digest -> exit 7 FA-REF-007 zero writes;
    //    exact digest -> commits replacement_plan_committed.
    let rep_intent = f.intent("confirm-sale-rep", "17.50");
    let rep_plan = ok(
        &f.book,
        &[
            "reverse",
            &sale_vid,
            "--reason",
            "WrongAmount",
            "--replace-with",
            &rep_intent,
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
    );
    let rep_bytes = text(&rep_plan, "bytes").to_string();
    let rep_cert = text(&rep_plan, "certificate_digest").to_string();
    let before_rep = head(&f.book);

    let (code, rep_mismatch) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &wrong_digest],
        Some(rep_bytes.as_bytes()),
    );
    assert_eq!(code, 7, "{}", rep_mismatch.render());
    assert_eq!(text(&rep_mismatch, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before_rep);

    let (code, rep_ok) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &rep_cert],
        Some(rep_bytes.as_bytes()),
    );
    assert_eq!(code, 0, "{}", rep_ok.render());
    assert_eq!(text(&rep_ok, "event"), "replacement_plan_committed");
    assert_eq!(text(&rep_ok, "certificate_digest"), rep_cert);

    // 3. BatchPlan: wrong digest -> exit 7 FA-REF-007 zero writes;
    //    exact digest -> commits batch_plan_committed.
    let batch_file = write(
        &f.dir,
        "confirm-batch.json",
        &format!(
            r#"{{"idempotency_key":"confirm-batch","intents":[{{"effective_date":"2026-03-14","idempotency_key":"confirm-batch-1","evidence":["{ev}"],"legs":[{{"side":"debit","account":"1000","amount":"3.00 USD"}},{{"side":"credit","account":"4000","amount":"3.00 USD"}}]}},{{"effective_date":"2026-03-15","idempotency_key":"confirm-batch-2","evidence":["{ev}"],"legs":[{{"side":"debit","account":"1000","amount":"4.00 USD"}},{{"side":"credit","account":"4000","amount":"4.00 USD"}}]}}]}}"#,
            ev = f.evidence
        ),
    );
    let batch_plan = ok(&f.book, &["post", "--intent", &batch_file, "--dry-run"]);
    let batch_bytes = text(&batch_plan, "bytes").to_string();
    let batch_cert = text(&batch_plan, "certificate_digest").to_string();
    let before_batch = head(&f.book);

    let (code, batch_mismatch) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &wrong_digest],
        Some(batch_bytes.as_bytes()),
    );
    assert_eq!(code, 7, "{}", batch_mismatch.render());
    assert_eq!(text(&batch_mismatch, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before_batch);

    let (code, batch_ok) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &batch_cert],
        Some(batch_bytes.as_bytes()),
    );
    assert_eq!(code, 0, "{}", batch_ok.render());
    assert_eq!(text(&batch_ok, "event"), "batch_plan_committed");
    assert_eq!(text(&batch_ok, "certificate_digest"), batch_cert);

    // 4. Bound MCP session (can_confirm == false):
    //    - non-dangerous PostPlan with wrong confirm_plan -> FA-REF-007 zero writes;
    //    - non-dangerous PostPlan with matching confirm_plan -> plan_committed;
    //    - dangerous voids PostPlan with matching confirm_plan -> STILL FA-REF-007 (fa-23r).
    let authority = LaunchAuthority::new(
        f.book.clone(),
        None,
        "operator",
        LaunchProfile::Preparer,
        &["post"],
    )
    .expect("launch authority");
    let bound_plan = f.plan(&f.intent("bound-confirm", "6.00"));
    let bound_bytes = text(&bound_plan, "bytes").to_string();
    let bound_cert = text(&bound_plan, "certificate_digest").to_string();
    let before_bound = head(&f.book);

    let run_bound_confirm = |bytes: &str, digest: &str| {
        let argv =
            ["commit", "--plan", "-", "--confirm-plan", digest, "--json"].map(str::to_string);
        let (code, out) = fa_with_authority(
            &argv,
            Files {
                cwd: None,
                stdin: Stdin::Forwarded(bytes.as_bytes().to_vec()),
            },
            &authority,
            true,
        );
        let line = json::parse(out.stdout.trim()).expect("bound confirm robot line");
        (code, line)
    };

    let (code, bound_bad) = run_bound_confirm(&bound_bytes, &wrong_digest);
    assert_eq!(code, 7, "{}", bound_bad.render());
    assert_eq!(text(&bound_bad, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before_bound);

    let (code, bound_good) = run_bound_confirm(&bound_bytes, &bound_cert);
    assert_eq!(code, 0, "{}", bound_good.render());
    assert_eq!(text(&bound_good, "event"), "plan_committed");
    assert_eq!(head(&f.book), before_bound + 1);

    let held = ok(
        &f.book,
        &[
            "reserve",
            "--intent",
            &f.intent("bound-hold", "8.00"),
            "--evidence",
            &f.evidence,
        ],
    );
    let void_file = write(
        &f.dir,
        "bound-void.json",
        &format!(
            r#"{{"effective_date":"2026-03-16","idempotency_key":"bound-void","resolves":"{}","disposition":"voids"}}"#,
            text(&held, "vid"),
        ),
    );
    let void_plan = ok(&f.book, &["resolve", "--intent", &void_file, "--dry-run"]);
    let void_bytes = text(&void_plan, "bytes").to_string();
    let void_cert = text(&void_plan, "certificate_digest").to_string();
    let before_void = head(&f.book);

    let (code, bound_void_refused) = run_bound_confirm(&void_bytes, &void_cert);
    assert_eq!(code, 7, "{}", bound_void_refused.render());
    assert_eq!(text(&bound_void_refused, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before_void);

    // Local owner CLI commits the same void plan with matching --confirm-plan.
    let (code, owner_void_ok) = run(
        &f.book,
        &["commit", "--plan", "-", "--confirm-plan", &void_cert],
        Some(void_bytes.as_bytes()),
    );
    assert_eq!(code, 0, "{}", owner_void_ok.render());
    assert_eq!(text(&owner_void_ok, "event"), "plan_committed");

    // 5. TransitionPlan (`fa period close`): --confirm-plan without --plan -> exit 2;
    //    wrong digest -> FA-REF-007 zero writes; matching digest -> period_transitioned.
    let period_plan = ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
    );
    let period_bytes = text(&period_plan, "bytes").to_string();
    let period_digest = text(&period_plan, "proposal_digest").to_string();
    let before_period = head(&f.book);

    let (code, no_plan) = run(
        &f.book,
        &[
            "period",
            "soft-close",
            "FY2026-P03",
            "--confirm-plan",
            &period_digest,
        ],
        None,
    );
    assert_eq!(code, 2, "{}", no_plan.render());
    assert_eq!(head(&f.book), before_period);

    let (code, period_mismatch) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--plan",
            "-",
            "--confirm-plan",
            &wrong_digest,
        ],
        Some(period_bytes.as_bytes()),
    );
    assert_eq!(code, 7, "{}", period_mismatch.render());
    assert_eq!(text(&period_mismatch, "refusal_id"), "FA-REF-007");
    assert_eq!(head(&f.book), before_period);

    let (code, period_ok) = run(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--plan",
            "-",
            "--confirm-plan",
            &period_digest,
        ],
        Some(period_bytes.as_bytes()),
    );
    assert_eq!(code, 0, "{}", period_ok.render());
    assert_eq!(text(&period_ok, "event"), "period_transitioned");
    assert_eq!(head(&f.book), before_period + 1);
}

/// A template that holds something of one entry is told what, in the words of
/// the entry file, and what to leave out of it. The same template without it is
/// planned.
#[test]
fn a_refused_recurring_template_names_the_condition_it_breaks() {
    let f = Fixture::with_book(
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        &["--time-zone", "UTC"],
    );
    let sale = f.intent("one-sale", "150.00");
    let posted = ok(
        &f.book,
        &["post", "--intent", &sale, "--evidence", &f.evidence],
    );
    let settles = format!(
        r#","settles":[{{"entry":"{}","ordinal":0,"amount":"150.00 USD"}}]"#,
        text(&posted, "vid")
    );
    let before = head(&f.book);
    let create = |name: &str, entry: &str, credit: &str| {
        let template = write(
            &f.dir,
            &format!("{name}.json"),
            &format!(
                r#"{{{entry}"effective_date":"2026-03-31","description":"Monthly fee","idempotency_key":"{name}","evidence":["{}"],"legs":[{{"side":"debit","account":"1000","amount":"150.00 USD"}},{{"side":"credit","account":"4000","amount":"150.00 USD"{credit}}}]}}"#,
                f.evidence
            ),
        );
        run(
            &f.book,
            &[
                "schedule",
                "recurring",
                "create",
                "fee",
                "--template",
                &template,
                "--every-months",
                "1",
                "--month-end",
                "ClampToMonthEnd",
                "--dry-run",
            ],
            None,
        )
    };
    let maturity = r#""receivable_maturity":[{"ordinal":0,"status":"contractual","installments":[{"due_date":"2026-04-30","amount":"150.00 USD"}]}],"#;
    for (name, entry, credit, held) in [
        (
            "dated",
            r#""document_date":"2026-03-30","#,
            "",
            "document_date belongs",
        ),
        (
            "period",
            r#""effective_period":"FY2026-P03","#,
            "",
            "effective_period belongs",
        ),
        (
            "related",
            r#""relates_to":"FY2025-P12","#,
            "",
            "relates_to belongs",
        ),
        ("settling", "", settles.as_str(), "settles belongs"),
        (
            "due",
            maturity,
            "",
            "the maturity (obligation_maturity, receivable_maturity) belongs",
        ),
        (
            "two",
            r#""document_date":"2026-03-30","effective_period":"FY2026-P03","#,
            "",
            "effective_period, document_date belong",
        ),
    ] {
        let (code, refused) = create(name, entry, credit);
        assert_eq!(code, 2, "{name}: {}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-100", "{name}");
        assert_eq!(
            text(&refused, "message"),
            format!(
                "a recurring template posts the same entry every time, and {held} to one entry"
            ),
            "{name}: only what this template holds is named"
        );
        let (what, _) = held.rsplit_once(' ').expect("the field and its verb");
        assert!(
            text(&refused, "fix").starts_with(&format!("leave {what} out of the template")),
            "{name}: {}",
            refused.render()
        );
        assert_eq!(
            text(get(get(&refused, "refusal"), "fix"), "command"),
            "fa robot-docs examples",
            "{name}: the first command only reads"
        );
    }
    let (code, planned) = create("plain", "", "");
    assert_eq!(code, 0, "{}", planned.render());
    assert_eq!(text(&planned, "event"), "recurring_plan");
    assert_eq!(head(&f.book), before, "planning records nothing");
}
