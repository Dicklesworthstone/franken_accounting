//! fa-7dw: AccessEvent (who read what) through real binary and bound-host
//! commands. Bound reads commit one AccessEvent before observing the book,
//! including Agent and writing sessions. Owner reads remain unrecorded.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json};

#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa-access-log-{}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("create {}: {e}", d.display()),
        }
    }
}

fn data(event: &Json) -> &Json {
    event.get("data").expect("data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{key} in {value:?}"))
}

fn number(value: &Json, key: &str) -> i128 {
    match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("{key}: {other:?}"),
    }
}

struct Fixture {
    dir: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        Self::with_book_args(&[])
    }

    fn with_book_args(book_args: &[&str]) -> Self {
        let mut f = Self {
            dir: temporary(),
            evidence: String::new(),
        };
        f.ok(&[&["book", "create", "--name", "Access log"][..], book_args].concat());
        std::fs::write(
            f.dir.join("chart.json"),
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
        )
        .unwrap();
        f.ok(&["chart", "import", "chart.json"]);
        f.ok(&["period", "create", "--fiscal-year", "2026"]);
        f.ok(&["period", "open", "FY2026-P03"]);
        std::fs::write(f.dir.join("receipt.txt"), b"March receipt").unwrap();
        let document = f.ok(&[
            "document",
            "add",
            "receipt.txt",
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ]);
        let evidence = text(data(&document), "oid").to_string();
        f.evidence = evidence.clone();
        std::fs::write(
            f.dir.join("sale.json"),
            r#"{"idempotency_key":"sale","effective_date":"2026-03-10","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"4000","amount":"5.00 USD"}]}"#,
        )
        .unwrap();
        f.ok(&["post", "--intent", "sale.json", "--evidence", &evidence]);
        f
    }

    fn run(&self, args: &[&str]) -> (i32, Json) {
        let (exit, mut events) = self.run_many(args);
        assert_eq!(events.len(), 1, "args={args:?}\n{events:?}");
        (exit, events.remove(0))
    }

    fn run_many(&self, args: &[&str]) -> (i32, Vec<Json>) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&self.dir)
            .args(["--book", "book"])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        let registry = fa_cli::verbs::registry().unwrap();
        let events = lines
            .into_iter()
            .map(|line| {
                registry
                    .check_line(line)
                    .unwrap_or_else(|error| panic!("robot schema: {error}\n{stdout}"));
                json::parse(line).unwrap()
            })
            .collect();
        (output.status.code().unwrap_or(-1), events)
    }

    fn ok(&self, args: &[&str]) -> Json {
        let (exit, event) = self.run(args);
        assert_eq!(exit, 0, "args={args:?}\n{event:?}");
        event
    }

    /// A Human token for `holder` holding `ops`; returns the token file and
    /// its commitment. Capabilities granting `restate` go through the real
    /// dual-control plan -> approve x2 -> commit flow (`sod_policy.toml#capability-issue-restate`).
    fn issue(&self, holder: &str, ops: &[&str]) -> (String, String) {
        let token = format!("{holder}.token");
        if ops.contains(&"restate") {
            let plan = format!("{holder}.issue.plan");
            let mut plan_args = vec![
                "capability",
                "issue",
                "--holder",
                holder,
                "--profile",
                "human",
                "--dry-run",
                "--plan-out",
                &plan,
                "--grant",
                "issue_capability",
            ];
            for op in ops {
                plan_args.extend(["--op", *op, "--grant", *op]);
            }
            let planned = self.ok(&plan_args);
            let digest = text(data(&planned), "proposal_digest").to_string();
            let a1 = self.ok(&[
                "approve",
                "--proposal",
                &digest,
                "--as",
                "approver-1",
                "--sign-key",
                &signing_key(&self.dir.join("book"), "approver-1"),
                "--grant",
                "approve",
            ]);
            let a2 = self.ok(&[
                "approve",
                "--proposal",
                &digest,
                "--as",
                "approver-2",
                "--sign-key",
                &signing_key(&self.dir.join("book"), "approver-2"),
                "--grant",
                "approve",
            ]);
            let v1 = text(data(&a1), "approval_vid").to_string();
            let v2 = text(data(&a2), "approval_vid").to_string();
            let mut commit_args = vec![
                "capability",
                "issue",
                "--plan",
                &plan,
                "--approval",
                &v1,
                "--approval",
                &v2,
                "--out",
                &token,
                "--grant",
                "issue_capability",
            ];
            for op in ops {
                commit_args.extend(["--grant", *op]);
            }
            let issued = self.ok(&commit_args);
            return (token, text(data(&issued), "commitment").to_string());
        }
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        let issued = self.ok(&args);
        (token, text(data(&issued), "commitment").to_string())
    }

    fn log(&self, extra: &[&str]) -> Json {
        let mut args = vec!["access", "log"];
        args.extend_from_slice(extra);
        data(&self.ok(&args)).clone()
    }

    fn head(&self) -> i128 {
        number(
            self.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    }

    fn bound(&self, authority: &LaunchAuthority, args: &[&str], input: Option<&str>) -> (u8, Json) {
        let mut argv = args
            .iter()
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>();
        argv.push("--json".to_string());
        let (exit, captured) = fa_with_authority(
            &argv,
            Files {
                cwd: Some(self.dir.clone()),
                stdin: input.map_or(Stdin::Missing, |bytes| {
                    Stdin::Forwarded(bytes.as_bytes().to_vec())
                }),
            },
            authority,
            true,
        );
        let lines = captured.stdout.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 1, "{args:?}: {captured:?}");
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap_or_else(|error| panic!("robot schema: {error}\n{captured:?}"));
        let event = json::parse(lines[0]).unwrap();
        assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
        (exit, event)
    }
}

#[test]
fn recorded_token_reads_are_counted_in_signed_checkpoint_coverage() {
    let f = Fixture::new();
    let (token, _) = f.issue("checkpoint-auditor", &["read"]);
    let before = f.ok(&["checkpoint", "create", "--grant", "witness"]);
    let before = data(&before);
    assert_eq!(number(before, "access_after_seq"), 1);
    assert_eq!(
        number(before.get("leaf_kinds").unwrap(), "access_events"),
        0
    );

    f.ok(&["--token", &token, "tb", "--period", "FY2026-P03"]);
    let log = f.log(&[]);
    assert_eq!(number(&log, "count"), 1);
    let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
    let after = f.ok(&["checkpoint", "create", "--grant", "witness"]);
    let after = data(&after);
    assert_eq!(text(after, "signatures"), "ed25519");
    assert_eq!(text(after, "prev_state_oid"), text(before, "oid"));
    assert_ne!(text(after, "root"), text(before, "root"));
    assert_eq!(
        number(after, "leaf_count"),
        number(before, "leaf_count") + 1
    );
    assert_eq!(number(after, "access_after_seq"), 1);
    assert_eq!(number(after.get("leaf_kinds").unwrap(), "access_events"), 1);
    assert!(number(after, "through_seq") >= number(access, "recorded_at"));

    let verified = f.ok(&["verify", "accumulator"]);
    assert_eq!(text(data(&verified), "status"), "verified");
    let states = data(&verified)
        .get("states")
        .and_then(Json::as_arr)
        .unwrap();
    assert_eq!(states.len(), 2);
    for (state, expected) in states.iter().zip([1, 0]) {
        assert_eq!(number(state, "access_after_seq"), 1);
        assert_eq!(
            number(state.get("leaf_kinds").unwrap(), "access_events"),
            expected
        );
    }
    let listed = f.ok(&["checkpoint", "list"]);
    let states = data(&listed)
        .get("checkpoints")
        .and_then(Json::as_arr)
        .unwrap();
    assert_eq!(states.len(), 2);
    assert!(
        states
            .iter()
            .all(|state| number(state, "access_after_seq") == 1)
    );
    assert_eq!(
        number(&f.log(&[]), "count"),
        1,
        "owner verification records no extra access"
    );
}

#[test]
fn token_reads_are_recorded_before_observation_even_when_the_holder_can_write() {
    let f = Fixture::new();
    let (auditor, commitment) = f.issue("auditor-1", &["read"]);
    let (preparer, preparer_commitment) = f.issue("preparer-1", &["read", "post"]);

    // Owner reads are not recorded.
    f.ok(&["tb", "--period", "FY2026-P03"]);
    assert_eq!(number(&f.log(&[]), "count"), 0);

    // A read-only token's trial balance: one event, recorded before the read
    // (the report's frontier is the event's own sequence).
    let tb = f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    let tb_known_at = number(tb.get("coordinate").unwrap(), "known_at");
    let log = f.log(&[]);
    assert_eq!(number(&log, "count"), 1, "{log:?}");
    let event = &log.get("events").and_then(Json::as_arr).unwrap()[0];
    assert_eq!(text(event, "principal_name"), "auditor-1");
    assert_eq!(text(event, "command"), "tb");
    assert_eq!(text(event, "capability"), commitment);
    assert_eq!(
        event.get("ops"),
        Some(&Json::Arr(vec![json::s("read")])),
        "{event:?}"
    );
    let recorded_at = number(event, "recorded_at");
    assert!(number(event, "observed_at") < recorded_at, "{event:?}");
    assert_eq!(
        tb_known_at, recorded_at,
        "the read observed the book only after its record was committed"
    );

    // Write authority never exempts a read from audit. The writing token's
    // report, too, sees the already committed AccessEvent.
    let tb = f.ok(&["--token", &preparer, "tb", "--period", "FY2026-P03"]);
    let log = f.log(&[]);
    assert_eq!(number(&log, "count"), 2);
    let writer = &log.get("events").and_then(Json::as_arr).unwrap()[1];
    assert_eq!(text(writer, "principal_name"), "preparer-1");
    assert_eq!(text(writer, "capability"), preparer_commitment);
    assert_eq!(
        number(tb.get("coordinate").unwrap(), "known_at"),
        number(writer, "recorded_at")
    );

    // The same read again is a second, distinct event; another command and
    // a refused command are recorded too (the record precedes the outcome).
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    f.ok(&["--token", &auditor, "explain", "period", "FY2026-P03"]);
    let log = f.log(&[]);
    let events = log.get("events").and_then(Json::as_arr).unwrap();
    assert_eq!(events.len(), 4, "{log:?}");
    assert_ne!(text(&events[0], "vid"), text(&events[2], "vid"));
    assert_eq!(
        text(&events[0], "request_digest"),
        text(&events[2], "request_digest"),
        "the same arguments digest alike"
    );
    assert_eq!(text(&events[3], "command"), "explain period");
    assert_ne!(
        text(&events[0], "request_digest"),
        text(&events[3], "request_digest")
    );

    // Filters: by principal and by a reproducible recorded interval.
    assert_eq!(number(&f.log(&["--reader", "preparer-1"]), "count"), 1);
    assert_eq!(number(&f.log(&["--reader", "auditor-1"]), "count"), 3);
    let first = number(&events[0], "recorded_at").to_string();
    let through = number(&events[2], "recorded_at").to_string();
    let after = through.clone();
    assert_eq!(number(&f.log(&["--since", &after]), "count"), 1);
    let bounded = f.log(&["--since", &first, "--through", &through]);
    assert_eq!(number(&bounded, "count"), 2, "{bounded:?}");
    assert_eq!(number(&bounded, "since"), number(&events[0], "recorded_at"));
    assert_eq!(
        number(&bounded, "through"),
        number(&events[2], "recorded_at")
    );
    let exact = f.log(&["--through", &through]);
    assert_eq!(number(&exact, "count"), 3, "{exact:?}");
    assert_eq!(
        exact.get("through"),
        Some(&Json::Int(number(&events[2], "recorded_at")))
    );

    // Reading the log under the read-only token records that read too, and
    // the answer includes it.
    let own = f.ok(&["--token", &auditor, "access", "log"]);
    let own = data(&own);
    assert_eq!(number(own, "count"), 5, "{own:?}");
    let last = own
        .get("events")
        .and_then(Json::as_arr)
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(text(last, "command"), "access log");

    // Planted negatives: malformed and inverted bounds are usage errors and
    // are rejected before a book read can be recorded.
    let (code, _) = f.run(&["access", "log", "--since", "soon"]);
    assert_eq!(code, 2);
    let (code, _) = f.run(&["access", "log", "--through", "later"]);
    assert_eq!(code, 2);
    let (code, _) = f.run(&["access", "log", "--since", "10", "--through", "9"]);
    assert_eq!(code, 2);
    assert_eq!(number(&f.log(&[]), "count"), 5);
}

#[test]
fn witness_and_hold_authority_do_not_suppress_a_readers_access_history() {
    let f = Fixture::new();
    for (principal, extra_op) in [
        ("auditor-witness", "witness"),
        ("investigator-hold", "hold"),
    ] {
        let (token, commitment) = f.issue(principal, &["read", extra_op]);
        let before = f.head();
        let read = f.ok(&["--token", &token, "document", "read", &f.evidence]);
        let log = f.log(&["--since", &before.to_string()]);
        assert_eq!(number(&log, "count"), 1, "{log:?}");
        let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
        assert_eq!(text(access, "principal_name"), principal);
        assert_eq!(text(access, "capability"), commitment);
        assert_eq!(text(access, "command"), "document read");
        assert_eq!(number(access, "observed_at"), before);
        assert_eq!(number(access, "recorded_at"), before + 1);
        assert_eq!(
            number(read.get("coordinate").unwrap(), "known_at"),
            before + 1
        );
        assert_eq!(
            text(data(&read).get("text").unwrap(), "untrusted_content"),
            "March receipt"
        );
    }
}

#[test]
fn bound_agent_and_preparer_reads_audit_documents_findings_and_streams_once() {
    let f = Fixture::new();
    std::fs::write(f.dir.join("bank.txt"), b"Account BANK-123, March statement").unwrap();
    let source = f.ok(&[
        "document",
        "add",
        "bank.txt",
        "--kind",
        "BankStatement",
        "--grade",
        "HumanUpload",
    ]);
    let source = text(data(&source), "oid");
    f.ok(&["document", "redact", source]);
    std::fs::write(
        f.dir.join("weekend.json"),
        r#"{"idempotency_key":"weekend","effective_date":"2026-03-14","legs":[{"side":"debit","account":"1000","amount":"7.00 USD"},{"side":"credit","account":"4000","amount":"7.00 USD"}]}"#,
    )
    .unwrap();
    f.ok(&[
        "post",
        "--intent",
        "weekend.json",
        "--evidence",
        &f.evidence,
    ]);
    let findings = f.ok(&["finding", "record", "jet.weekend"]);
    assert_eq!(number(data(&findings), "finding_count"), 1);
    let finding = data(&findings)
        .get("finding_ids")
        .and_then(Json::as_arr)
        .unwrap()[0]
        .as_str()
        .unwrap();

    for (principal, profile) in [
        ("agent-reader", LaunchProfile::Agent),
        ("preparer-reader", LaunchProfile::Preparer),
    ] {
        let authority = LaunchAuthority::new(
            f.dir.join("book"),
            None,
            principal,
            profile,
            &["read", "post", "produce"],
        )
        .unwrap();
        let start = f.head();
        for args in [
            vec!["document", "read", source],
            vec!["finding", "show", finding],
            vec!["export", "ndjson", "--period", "FY2026-P03"],
            vec!["query", "CALL fa.access_log"],
        ] {
            let before = f.head();
            let (exit, result) = f.bound(&authority, &args, None);
            assert_eq!(exit, 0, "{principal}: {args:?}: {result:?}");
            let log = f.log(&["--since", &before.to_string()]);
            assert_eq!(
                number(&log, "count"),
                1,
                "one receipt for the entire response: {log:?}"
            );
            let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
            assert_eq!(text(access, "principal_name"), principal);
            assert_eq!(number(access, "observed_at"), before);
            assert_eq!(number(access, "recorded_at"), before + 1);
            assert_eq!(f.head(), before + 1, "the read only publishes its receipt");
            assert_eq!(
                number(result.get("coordinate").unwrap(), "known_at"),
                number(access, "recorded_at"),
                "{principal}: {args:?}: the read cannot disclose an observation made before its receipt commits"
            );
            match args[0] {
                "document" => {
                    assert_eq!(text(data(&result), "view"), "redacted");
                    assert_eq!(data(&result).get("text"), Some(&Json::Null));
                    assert_eq!(data(&result).get("bytes_hex"), Some(&Json::Null));
                    assert!(!result.render().contains("BANK-123"));
                }
                "export" => {
                    let files = data(&result).get("files").and_then(Json::as_arr).unwrap();
                    let stream = files
                        .iter()
                        .find(|file| text(file, "name") == "gl.ndjson")
                        .unwrap();
                    let content = text(stream, "content");
                    assert_eq!(
                        fa_formats::csv_gl::verify_ndjson_gl_stream(content).unwrap(),
                        4
                    );
                    let header = json::parse(content.lines().next().unwrap()).unwrap();
                    assert_eq!(
                        number(&header, "known_at_seq"),
                        number(access, "recorded_at")
                    );
                }
                "query" => {
                    let rows = data(&result).get("events").and_then(Json::as_arr).unwrap();
                    assert_eq!(text(rows.last().unwrap(), "command"), "query");
                    assert_eq!(text(rows.last().unwrap(), "vid"), text(access, "vid"));
                }
                _ => {}
            }
        }
        assert_eq!(number(&f.log(&["--since", &start.to_string()]), "count"), 4);
    }
}

#[test]
fn a_bound_plan_audits_before_its_basis_and_commit_does_not_invalidate_the_plan() {
    let f = Fixture::new();
    let authority = LaunchAuthority::new(
        f.dir.join("book"),
        None,
        "preparer-planner",
        LaunchProfile::Preparer,
        &["read", "post"],
    )
    .unwrap();
    let intent = r#"{"idempotency_key":"planned-sale","effective_date":"2026-03-10","legs":[{"side":"debit","account":"1000","amount":"3.00 USD"},{"side":"credit","account":"4000","amount":"3.00 USD"}]}"#;
    let before = f.head();
    let (exit, planned) = f.bound(
        &authority,
        &[
            "post",
            "--intent",
            "-",
            "--evidence",
            &f.evidence,
            "--dry-run",
        ],
        Some(intent),
    );
    assert_eq!(exit, 0, "{planned:?}");
    assert_eq!(text(&planned, "event"), "plan");
    let log = f.log(&["--since", &before.to_string()]);
    assert_eq!(number(&log, "count"), 1);
    let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
    assert_eq!(text(access, "command"), "post");
    assert_eq!(number(access, "observed_at"), before);
    assert_eq!(number(access, "recorded_at"), before + 1);
    assert_eq!(
        f.head(),
        before + 1,
        "rehearsal publishes its access record, no entry"
    );

    let bytes = text(data(&planned), "bytes");
    let (exit, committed) = f.bound(&authority, &["commit", "--plan", "-"], Some(bytes));
    assert_eq!(
        exit, 0,
        "the access receipt must precede acquisition of the guarded basis: {committed:?}"
    );
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(
        data(&committed).get("already_recorded"),
        Some(&Json::Bool(false))
    );
    assert_eq!(f.head(), before + 2);
    assert_eq!(
        number(&f.log(&[]), "count"),
        1,
        "commit must not self-invalidate by recording another read"
    );
    let (exit, repeated) = f.bound(&authority, &["commit", "--plan", "-"], Some(bytes));
    assert_eq!(exit, 0, "{repeated:?}");
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&repeated), "vid"), text(data(&committed), "vid"));
    assert_eq!(f.head(), before + 2);
}

/// fa-1nx under fa-7dw: another session's read between a plan and its
/// commit publishes only its access receipt, which changes nothing the plan
/// reviewed, so the plan still commits. An accounting post in between still
/// invalidates the plan (the negative control).
#[test]
fn another_sessions_access_receipt_does_not_invalidate_a_plan() {
    let f = Fixture::new();
    let book = f.dir.join("book");
    let planner = LaunchAuthority::new(
        book.clone(),
        None,
        "preparer-planner",
        LaunchProfile::Preparer,
        &["read", "post"],
    )
    .unwrap();
    let reader =
        LaunchAuthority::new(book, None, "agent-reader", LaunchProfile::Agent, &["read"]).unwrap();
    let intent = |key: &str| {
        format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-10","legs":[{{"side":"debit","account":"1000","amount":"3.00 USD"}},{{"side":"credit","account":"4000","amount":"3.00 USD"}}]}}"#
        )
    };
    let plan = |key: &str| {
        let (exit, planned) = f.bound(
            &planner,
            &[
                "post",
                "--intent",
                "-",
                "--evidence",
                &f.evidence,
                "--dry-run",
            ],
            Some(intent(key).as_str()),
        );
        assert_eq!(exit, 0, "{planned:?}");
        assert_eq!(text(&planned, "event"), "plan");
        text(data(&planned), "bytes").to_string()
    };

    let planned = plan("receipt-tolerant");
    let snapshot = f.head();
    let (exit, read) = f.bound(&reader, &["tb", "--period", "FY2026-P03"], None);
    assert_eq!(exit, 0, "{read:?}");
    let log = f.log(&["--since", &snapshot.to_string()]);
    assert_eq!(number(&log, "count"), 1);
    let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
    assert_eq!(text(access, "principal_name"), "agent-reader");
    assert_eq!(text(access, "command"), "tb");
    assert_eq!(
        f.head(),
        snapshot + 1,
        "the read published only its receipt"
    );
    let (exit, committed) = f.bound(&planner, &["commit", "--plan", "-"], Some(planned.as_str()));
    assert_eq!(
        exit, 0,
        "another session's access receipt must not invalidate the plan: {committed:?}"
    );
    assert_eq!(text(&committed, "event"), "plan_committed");
    assert_eq!(
        data(&committed).get("already_recorded"),
        Some(&Json::Bool(false))
    );

    let invalidated = plan("receipt-control");
    std::fs::write(
        f.dir.join("between.json"),
        r#"{"idempotency_key":"between-sale","effective_date":"2026-03-11","legs":[{"side":"debit","account":"1000","amount":"7.00 USD"},{"side":"credit","account":"4000","amount":"7.00 USD"}]}"#,
    )
    .unwrap();
    f.ok(&[
        "post",
        "--intent",
        "between.json",
        "--evidence",
        &f.evidence,
    ]);
    let before = f.head();
    let (exit, refused) = f.bound(
        &planner,
        &["commit", "--plan", "-"],
        Some(invalidated.as_str()),
    );
    assert_eq!(
        exit, 6,
        "an accounting post still invalidates the plan: {refused:?}"
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-034");
    assert_eq!(f.head(), before);
}

#[test]
fn a_historical_export_keeps_its_prefix_after_recording_current_access() {
    let f = Fixture::new();
    let authority = LaunchAuthority::new(
        f.dir.join("book"),
        None,
        "historical-export-reader",
        LaunchProfile::Preparer,
        &["read", "produce"],
    )
    .unwrap();
    let selected = f.head();
    std::fs::write(
        f.dir.join("later.json"),
        r#"{"idempotency_key":"later-sale","effective_date":"2026-03-11","legs":[{"side":"debit","account":"1000","amount":"7.00 USD"},{"side":"credit","account":"4000","amount":"7.00 USD"}]}"#,
    )
    .unwrap();
    f.ok(&["post", "--intent", "later.json", "--evidence", &f.evidence]);
    let before = f.head();
    assert!(before > selected);
    let prefix = selected.to_string();
    let (exit, result) = f.bound(
        &authority,
        &[
            "export",
            "ndjson",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &prefix,
        ],
        None,
    );
    assert_eq!(exit, 0, "{result:?}");
    assert_eq!(
        number(result.get("coordinate").unwrap(), "known_at"),
        selected
    );
    assert_eq!(number(data(&result), "entries"), 1);
    let files = data(&result).get("files").and_then(Json::as_arr).unwrap();
    let stream = files
        .iter()
        .find(|file| text(file, "name") == "gl.ndjson")
        .unwrap();
    let content = text(stream, "content");
    assert_eq!(
        fa_formats::csv_gl::verify_ndjson_gl_stream(content).unwrap(),
        2
    );
    let header = json::parse(content.lines().next().unwrap()).unwrap();
    assert_eq!(number(&header, "known_at_seq"), selected);
    let log = f.log(&["--since", &before.to_string()]);
    assert_eq!(number(&log, "count"), 1);
    let access = &log.get("events").and_then(Json::as_arr).unwrap()[0];
    assert_eq!(number(access, "observed_at"), before);
    assert_eq!(number(access, "recorded_at"), before + 1);
    assert_eq!(f.head(), before + 1);
}

#[test]
fn unauthorized_and_revoked_readers_disclose_nothing_and_publish_no_access_event() {
    let f = Fixture::new();
    let writer = LaunchAuthority::new(
        f.dir.join("book"),
        None,
        "writer-without-read",
        LaunchProfile::Agent,
        &["post"],
    )
    .unwrap();
    let (token, commitment) = f.issue("revoked-reader", &["read", "post", "produce"]);
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let before = f.head();
    for args in [
        vec!["document", "read", &f.evidence],
        // A syntactically valid certificate selector must never be looked up
        // for a caller without current authority. Omitting it is only usage.
        vec![
            "finding",
            "list",
            "--certificate",
            "C:0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["export", "ndjson", "--period", "FY2026-P03"],
    ] {
        let (exit, refused) = f.bound(&writer, &args, None);
        assert_eq!(exit, 7, "{args:?}: {refused:?}");
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
        assert_eq!(refused.get("book"), Some(&Json::Null));
        assert!(!refused.render().contains("March receipt"));
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-011");

        let mut revoked_args = vec!["--token", token.as_str()];
        revoked_args.extend_from_slice(&args);
        let (exit, refused) = f.run(&revoked_args);
        assert_eq!(exit, 7, "{revoked_args:?}: {refused:?}");
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
        assert_eq!(refused.get("book"), Some(&Json::Null));
        assert!(!refused.render().contains("March receipt"));
        assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-023");
        assert_eq!(f.head(), before);
        assert_eq!(number(&f.log(&[]), "count"), 0);
    }
}

#[test]
fn access_publication_at_token_expiry_keeps_receipt_but_returns_no_book_data() {
    let f = Fixture::new();
    // Exercise both standard book-open paths. Book info uses open; document
    // list uses open_admitted with its own whole-book read check.
    for (command, event) in [
        (["book", "info"], "book"),
        (["document", "list"], "documents"),
    ] {
        let holder = format!("expiring-{}", command[0]);
        let token = format!("{holder}.token");
        let before_issue = f.head();
        let expires_at = before_issue + 3;
        f.ok(&[
            "capability",
            "issue",
            "--holder",
            &holder,
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--expires-at",
            &expires_at.to_string(),
            "--out",
            &token,
        ]);
        assert_eq!(f.head(), before_issue + 1);
        let args = ["--token", &token, command[0], command[1]];

        let delivered = f.ok(&args);
        assert_eq!(text(&delivered, "event"), event);
        assert_eq!(
            number(delivered.get("coordinate").unwrap(), "known_at"),
            expires_at - 1
        );

        let check_refusal = |expected_head| {
            let (exit, refused) = f.run(&args);
            assert_eq!(exit, 7, "{args:?}: {refused:?}");
            assert_eq!(text(&refused, "event"), "error");
            assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-014");
            assert_eq!(
                text(data(&refused), "message"),
                format!("the capability expired at commit sequence {expires_at}")
            );
            assert_eq!(refused.get("book"), Some(&Json::Null));
            assert_eq!(refused.get("coordinate"), Some(&Json::Null));
            assert_eq!(f.head(), expected_head);
        };
        // The first refusal retains an attempt because it entered below the
        // exclusive bound. A later retry reveals no new head and adds no row.
        check_refusal(expires_at);
        let _ = f.issue(&format!("independent-{}", command[0]), &["read"]);
        check_refusal(expires_at + 1);
        let log = f.log(&["--reader", &holder]);
        let events = log.get("events").and_then(Json::as_arr).unwrap();
        assert_eq!(events.len(), 2);
        for (row, recorded_at) in events.iter().zip([expires_at - 1, expires_at]) {
            assert_eq!(number(row, "recorded_at"), recorded_at);
            assert_eq!(number(row, "observed_at"), recorded_at - 1);
            assert_eq!(text(row, "command"), command.join(" "));
        }
    }
}

/// fa-5c1, the runtime graph queried: `fa query "CALL fa.access_log"` is the
/// access log itself, so a read-only token session's query lists that
/// session's own read, which was recorded (command `query`) before the query
/// observed the book. One reader's events, and the coordinates the log
/// cannot honour, are refused rather than ignored.
#[test]
fn a_query_over_the_runtime_graph_lists_the_callers_own_session() {
    let f = Fixture::new();
    let (auditor, commitment) = f.issue("auditor-7", &["read"]);
    let (other, _) = f.issue("auditor-8", &["read"]);
    f.ok(&["--token", &other, "tb", "--period", "FY2026-P03"]);

    let queried = f.ok(&["--token", &auditor, "query", "CALL fa.access_log"]);
    assert_eq!(text(&queried, "event"), "access_log", "{queried:?}");
    let events = data(&queried).get("events").and_then(Json::as_arr).unwrap();
    assert_eq!(events.len(), 2, "{queried:?}");
    let own = events.last().unwrap();
    assert_eq!(text(own, "principal_name"), "auditor-7");
    assert_eq!(text(own, "capability"), commitment);
    assert_eq!(text(own, "command"), "query");
    // The same read through the CLI verb answers the same events, its own
    // read added.
    let direct = f.log(&[]);
    assert_eq!(number(&direct, "count"), 2, "{direct:?}");

    // One reader's: the other auditor's trial balance alone.
    let theirs = f.ok(&["query", "CALL fa.access_log('auditor-8')"]);
    let theirs = data(&theirs).get("events").and_then(Json::as_arr).unwrap();
    assert_eq!(theirs.len(), 1, "{theirs:?}");
    assert_eq!(text(&theirs[0], "command"), "tb");

    // Unsupported coordinates are refused by the profile before the book
    // opens, so nothing more is recorded.
    for statement in [
        "CALL fa.access_log AS KNOWN AT '2026-03-15T00:00:00Z'",
        "CALL fa.access_log AT BRANCH 'scenario:x'",
    ] {
        let (code, refused) = f.run(&["--token", &auditor, "query", statement]);
        assert_ne!(code, 0, "{statement}: {refused:?}");
        assert!(
            refused.render().contains("fa.access_log"),
            "{statement}: {refused:?}"
        );
    }
    assert_eq!(number(&f.log(&["--reader", "auditor-7"]), "count"), 1);
}

#[test]
fn certified_historical_access_logs_replay_their_original_interval_after_later_reads() {
    let f = Fixture::new();
    let (auditor, _) = f.issue("historical-auditor", &["read"]);
    let (producer, commitment) = f.issue("historical-producer", &["read", "produce"]);
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    let selected = f.head();
    let prefix = selected.to_string();
    let original = f.log(&["--through", &prefix]);
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    let accounting = data(&f.ok(&["tb", "--period", "FY2026-P03"])).clone();
    let (exit, events) = f.run_many(&[
        "--token",
        &producer,
        "access",
        "log",
        "--through",
        &prefix,
        "--certify",
        "--certificate-out",
        "historical-access.cert",
    ]);
    assert_eq!(exit, 0, "{events:?}");
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(text(&events[0], "event"), "access_log");
    assert_eq!(data(&events[0]), &original);
    assert_eq!(
        number(events[0].get("coordinate").unwrap(), "known_at"),
        selected
    );
    let receipt = data(&events[1]);
    assert_eq!(text(receipt, "output_format"), fa::ACCESS_LOG_OUTPUT_FORMAT);
    assert_eq!(
        text(receipt, "replay_scope"),
        "fa-access-log-over-retained-prefix"
    );
    assert_eq!(
        text(receipt, "authority"),
        format!("capability:{commitment}")
    );
    let digest = format!("C:{}", text(receipt, "oid"));
    let replay = f.ok(&["replay", &digest]);
    assert_eq!(data(&replay), &original);
    assert_eq!(
        number(replay.get("coordinate").unwrap(), "known_at"),
        selected
    );
    let file_replay = f.ok(&["replay", "historical-access.cert"]);
    assert_eq!(data(&file_replay), &original);
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    let status = f.ok(&["certificate", "status", &digest]);
    assert_eq!(text(data(&status), "status"), "Current");
    let before = number(&accounting, "known_at");
    let after = f.head();
    assert!(
        after > before,
        "access receipts and certificate retention advance the book"
    );
    assert_eq!(
        data(&f.ok(&[
            "tb",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &before.to_string()
        ])),
        &accounting,
    );
    let mut expected = accounting;
    let Json::Obj(fields) = &mut expected else {
        panic!("trial balance object")
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == "known_at")
        .unwrap()
        .1 = Json::Int(after);
    assert_eq!(data(&f.ok(&["tb", "--period", "FY2026-P03"])), &expected);

    // The CALL surface carries the same original-prefix certificate family.
    let statement = format!("EXPLAIN (CERTIFICATE) CALL fa.access_log AS KNOWN AT {selected}");
    let (exit, called) = f.run_many(&["--token", &producer, "query", &statement]);
    assert_eq!(exit, 0, "{called:?}");
    assert_eq!(data(&called[0]), &original);
    assert_eq!(text(data(&called[1]), "oid"), text(receipt, "oid"));

    // The artifact binds its original book even when supplied as a file.
    let other = Fixture::new();
    let path = f.dir.join("historical-access.cert");
    let (exit, refused) = other.run(&["replay", path.to_str().unwrap()]);
    assert_eq!(exit, 8, "{refused:?}");
}

#[test]
fn open_access_certificates_track_the_same_reader_and_require_current_authority() {
    let f = Fixture::new();
    let (auditor, commitment) = f.issue("certificate-auditor", &["read", "produce"]);
    let (other, _) = f.issue("other-auditor", &["read"]);
    let (exit, events) = f.run_many(&[
        "--token",
        &auditor,
        "access",
        "log",
        "--reader",
        "certificate-auditor",
        "--certify",
    ]);
    assert_eq!(exit, 0, "{events:?}");
    assert_eq!(events.len(), 2, "{events:?}");
    let original = data(&events[0]);
    let receipt = data(&events[1]);
    assert_eq!(
        text(receipt, "authority"),
        format!("capability:{commitment}")
    );
    let digest = format!("C:{}", text(receipt, "oid"));
    assert_eq!(
        number(original, "count"),
        1,
        "the producer's read is recorded"
    );
    f.ok(&["--token", &other, "tb", "--period", "FY2026-P03"]);
    assert_eq!(
        text(data(&f.ok(&["certificate", "status", &digest])), "status"),
        "Current"
    );
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    assert_eq!(
        text(data(&f.ok(&["certificate", "status", &digest])), "status"),
        "Changed"
    );
    assert_eq!(data(&f.ok(&["replay", &digest])), original);

    let before = f.head();
    let (exit, refused) = f.run(&["--token", &other, "access", "log", "--certify"]);
    assert_eq!(exit, 7, "{refused:?}");
    assert_eq!(
        f.head(),
        before,
        "missing produce is refused before recording a read"
    );
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let before = f.head();
    let (exit, refused) = f.run(&["--token", &auditor, "replay", &digest]);
    assert_eq!(exit, 7, "{refused:?}");
    assert_eq!(refused.get("coordinate"), Some(&Json::Null));
    assert_eq!(
        f.head(),
        before,
        "a saved producer does not restore revoked authority"
    );
}

#[test]
fn a_pinned_reader_can_read_its_historical_access_prefix_but_not_head() {
    let f = Fixture::new();
    let (auditor, _) = f.issue("source-auditor", &["read"]);
    f.ok(&["--token", &auditor, "tb", "--period", "FY2026-P03"]);
    let selected = f.head();
    let prefix = selected.to_string();
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "pinned-auditor",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "produce",
        "--known-at-most",
        &prefix,
        "--out",
        "pinned.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "produce",
    ]);
    let direct = f.ok(&[
        "--token",
        "pinned.token",
        "access",
        "log",
        "--through",
        &prefix,
    ]);
    assert_eq!(number(data(&direct), "count"), 1);
    assert_eq!(
        number(direct.get("coordinate").unwrap(), "known_at"),
        selected
    );
    let statement = format!("CALL fa.access_log AS KNOWN AT {selected}");
    let call = f.ok(&["--token", "pinned.token", "query", &statement]);
    assert_eq!(data(&call), data(&direct));
    let certified_call = format!("EXPLAIN (CERTIFICATE) {statement}");
    for args in [
        vec!["--token", "pinned.token", "access", "log"],
        vec!["--token", "pinned.token", "query", "CALL fa.access_log"],
        // Retention publishes metadata at HEAD and keeps the shared artifact
        // path's current whole-book authority. These fail before the receipt.
        vec![
            "--token",
            "pinned.token",
            "access",
            "log",
            "--through",
            &prefix,
            "--certify",
        ],
        vec!["--token", "pinned.token", "query", &certified_call],
    ] {
        let before = f.head();
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, 7, "{refused:?}");
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
        assert_eq!(f.head(), before);
    }
}

#[test]
fn export_and_verify_export_commit_access_before_observation_and_preserve_time_evidence() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;

    const LOWER_NS: u64 = 1_773_576_000_000_000_000;
    const UPPER_NS: u64 = 1_773_576_010_000_000_000;
    const INSTANT: &str = "2026-03-15T12:00:05Z";

    let f = Fixture::new();
    let book_dir = f.dir.join("book");
    let (lower_seq, upper_seq) = {
        let keys = fa::BookKeys::load(&book_dir.join("book.keys")).unwrap();
        let mut book = fa::Book::open_dir(&book_dir, keys, fa::Entropy::deterministic(77)).unwrap();
        let runtime = RuntimeBuilder::new().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let witness =
            fa::Capability::embedded(fa_model::principal_vid("export-time-witness"), &["witness"])
                .unwrap();
        let lower = runtime
            .block_on(book.record_tick(&cx, LOWER_NS, true, &witness))
            .unwrap()
            .unwrap();
        let upper = runtime
            .block_on(book.record_tick(&cx, UPPER_NS, true, &witness))
            .unwrap()
            .unwrap();
        (
            i128::from(lower.recorded_at.0),
            i128::from(upper.recorded_at.0),
        )
    };

    // 1. Instant --as-known-at on `fa export` must preserve `coordinate.time_evidence`.
    let instant_export = f.ok(&[
        "export",
        "ndjson",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        INSTANT,
    ]);
    let coord = instant_export.get("coordinate").unwrap();
    assert_eq!(number(coord, "known_at"), lower_seq);
    let time = coord.get("time_evidence").unwrap();
    assert_eq!(
        time.get("lower").and_then(|t| t.get("recorded_at")),
        Some(&Json::Int(lower_seq)),
        "{}",
        instant_export.render()
    );
    assert_eq!(
        time.get("upper").and_then(|t| t.get("recorded_at")),
        Some(&Json::Int(upper_seq)),
        "{}",
        instant_export.render()
    );

    // Export a valid file at the current prefix and build a tampered copy.
    let exported = f.ok(&[
        "export",
        "ndjson",
        "--period",
        "FY2026-P03",
        "--out",
        "good.ndjson",
    ]);
    let exported_seq = number(data(&exported), "known_at");
    let raw = std::fs::read_to_string(f.dir.join("good.ndjson")).unwrap();
    let tampered = raw.replace("5.00", "6.00");
    assert_ne!(tampered, raw);
    std::fs::write(f.dir.join("tampered.ndjson"), tampered).unwrap();

    // Issue pinned (historical) and unrestricted tokens, then advance HEAD beyond pin.
    let pin = f.head();
    let pin_str = pin.to_string();
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "pinned-exporter",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "produce",
        "--known-at-most",
        &pin_str,
        "--out",
        "pinned-export.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "produce",
    ]);
    let (exporter, _) = f.issue("open-exporter", &["read", "produce", "verify"]);
    assert!(f.head() > pin);

    // 2. Explicit head + 1 refuses before committing an AccessEvent.
    let before_future = f.head();
    let future_seq = (before_future + 1).to_string();
    let (exit, denied_future) = f.run(&[
        "--token",
        &exporter,
        "export",
        "ndjson",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &future_seq,
    ]);
    assert_eq!(exit, 2, "{}", denied_future.render());
    assert!(
        text(data(&denied_future), "message").contains("beyond book head"),
        "{}",
        denied_future.render()
    );
    assert_eq!(denied_future.get("coordinate"), Some(&Json::Null));
    assert_eq!(denied_future.get("book"), Some(&Json::Null));
    assert_eq!(f.head(), before_future);

    // 3. A pinned historical export error after admission records AccessEvent
    //    and keeps the pinned coordinate rather than leaking HEAD.
    let before_pinned_err = f.head();
    let (exit, pinned_err) = f.run(&[
        "--token",
        "pinned-export.token",
        "export",
        "ads",
        "--account",
        "NO_SUCH_ACCT",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &pin_str,
    ]);
    assert_eq!(exit, 3, "{}", pinned_err.render());
    assert!(
        text(data(&pinned_err), "message").contains("no account `NO_SUCH_ACCT` as known at"),
        "{}",
        pinned_err.render()
    );
    assert!(
        pinned_err.render().contains(r#""code":"FA-REF-004""#),
        "{}",
        pinned_err.render()
    );
    assert_eq!(f.head(), before_pinned_err + 1);
    assert_eq!(
        number(pinned_err.get("coordinate").unwrap(), "known_at"),
        pin,
        "{}",
        pinned_err.render()
    );

    // 4. `verify export` on a tampered file commits its AccessEvent before
    //    observing the journal and stamps the claimed prefix, never a later HEAD.
    let before_verify = f.head();
    let (exit, failed_verify) = f.run(&[
        "--token",
        &exporter,
        "verify",
        "export",
        "ndjson",
        "tampered.ndjson",
    ]);
    assert_eq!(exit, 8, "{}", failed_verify.render());
    assert_eq!(f.head(), before_verify + 1);
    assert_eq!(
        number(failed_verify.get("coordinate").unwrap(), "known_at"),
        exported_seq,
        "{}",
        failed_verify.render()
    );
}

#[test]
fn instant_reads_preserve_time_evidence_and_refuse_future_prefix_on_asset_subledger_and_sample() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;

    const LOWER_NS: u64 = 1_773_576_000_000_000_000;
    const UPPER_NS: u64 = 1_773_576_010_000_000_000;
    const INSTANT: &str = "2026-03-15T12:00:05Z";

    let f = Fixture::new();
    let book_dir = f.dir.join("book");
    let (lower_seq, upper_seq) = {
        let keys = fa::BookKeys::load(&book_dir.join("book.keys")).unwrap();
        let mut book = fa::Book::open_dir(&book_dir, keys, fa::Entropy::deterministic(88)).unwrap();
        let runtime = RuntimeBuilder::new().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let witness =
            fa::Capability::embedded(fa_model::principal_vid("batch2b-witness"), &["witness"])
                .unwrap();
        let lower = runtime
            .block_on(book.record_tick(&cx, LOWER_NS, true, &witness))
            .unwrap()
            .unwrap();
        let upper = runtime
            .block_on(book.record_tick(&cx, UPPER_NS, true, &witness))
            .unwrap()
            .unwrap();
        (
            i128::from(lower.recorded_at.0),
            i128::from(upper.recorded_at.0),
        )
    };

    let (reader, _) = f.issue("batch2b-reader", &["read"]);

    let commands: &[(&str, Vec<&str>)] = &[
        ("schedule asset list", vec!["schedule", "asset", "list"]),
        (
            "schedule asset register",
            vec!["schedule", "asset", "register"],
        ),
        ("subledger list", vec!["subledger", "list"]),
        (
            "sample uniform",
            vec![
                "sample",
                "uniform",
                "--account",
                "1000",
                "--size",
                "1",
                "--seed",
                "1",
            ],
        ),
    ];

    // 1. Instant --as-known-at preserves `coordinate.time_evidence` across all four commands.
    for (label, base) in commands {
        let mut args = base.clone();
        args.extend(["--as-known-at", INSTANT]);
        let res = f.ok(&args);
        let coord = res.get("coordinate").unwrap();
        assert_eq!(
            number(coord, "known_at"),
            lower_seq,
            "{label}: {}",
            res.render()
        );
        let time = coord.get("time_evidence").unwrap();
        assert_eq!(
            time.get("lower").and_then(|t| t.get("recorded_at")),
            Some(&Json::Int(lower_seq)),
            "{label}: {}",
            res.render()
        );
        assert_eq!(
            time.get("upper").and_then(|t| t.get("recorded_at")),
            Some(&Json::Int(upper_seq)),
            "{label}: {}",
            res.render()
        );
    }

    // 2. Explicit head + 1 under an unrestricted bound token refuses exit 2
    //    with null coordinate/book and zero AccessEvents.
    for (label, base) in commands {
        let before = f.head();
        let future = (before + 1).to_string();
        let mut args = vec!["--token", &reader];
        args.extend(base.iter().copied());
        args.extend(["--as-known-at", &future]);
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, 2, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on future seq"
        );
    }

    // 3. Explicit head + 1 on `access log --through`, `document list --as-known-at`,
    //    and `query ... AS KNOWN AT` must refuse before committing an AccessEvent.
    let before = f.head();
    let future = (before + 1).to_string();
    let query_stmt = format!("CALL fa.access_log AS KNOWN AT {future}");
    for (label, args) in [
        (
            "access log --through",
            vec![
                "--token",
                reader.as_str(),
                "access",
                "log",
                "--through",
                future.as_str(),
            ],
        ),
        (
            "document list --as-known-at",
            vec![
                "--token",
                reader.as_str(),
                "document",
                "list",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "query AS KNOWN AT",
            vec!["--token", reader.as_str(), "query", query_stmt.as_str()],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, 2, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on future seq"
        );
    }

    // 4. Explicit head + 1 on whole-book prefix reads (`event list`, `rule list`,
    //    `chart roles`, `dimension list`, `dimension constraints`, and
    //    `finding runs`) must refuse before committing an AccessEvent.
    let before = f.head();
    let future = (before + 1).to_string();
    for (label, expected_exit, args) in [
        (
            "event list --as-known-at",
            2,
            vec![
                "--token",
                reader.as_str(),
                "event",
                "list",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "rule list --as-known-at",
            2,
            vec![
                "--token",
                reader.as_str(),
                "rule",
                "list",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "chart roles --as-known-at",
            2,
            vec![
                "--token",
                reader.as_str(),
                "chart",
                "roles",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "dimension list --as-known-at",
            2,
            vec![
                "--token",
                reader.as_str(),
                "dimension",
                "list",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "dimension constraints --as-known-at",
            2,
            vec![
                "--token",
                reader.as_str(),
                "dimension",
                "constraints",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "finding runs --known-at",
            8,
            vec![
                "--token",
                reader.as_str(),
                "finding",
                "runs",
                "--known-at",
                future.as_str(),
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label}: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on future seq"
        );
    }
}

/// Batch 5 fresh-eyes regressions (doctrine 8):
/// - `fa post --review` must enforce Op::Post, AgentOnTrunk, `requires_dry_run`
///   (without `--dry-run`), and current token status before reading `--review`,
///   stamping the coordinate, or logging an AccessEvent.
/// - `explain entry|lineage|evidence|period|register`, `entry show`, and
///   `trace --render` must judge scope/pin caveats inside `open_admitted`,
///   never stamping HEAD or logging an AccessEvent on out-of-scope refusal.
/// - `capability revoke` and `recover projections` must refuse `--requires-dry-run`
///   inside `open_admitted` with zero AccessEvent.
/// - `verify export part370` must validate the package files before committing an
///   AccessEvent.
#[test]
fn post_review_and_explain_refuse_without_leaking_head_or_access_event() {
    let f = Fixture::new();
    // Create a second intent and seal it as a review, plus record a posted vid.
    std::fs::write(
        f.dir.join("sale2.json"),
        r#"{"idempotency_key":"sale-review","effective_date":"2026-03-12","legs":[{"side":"debit","account":"1000","amount":"9.00 USD"},{"side":"credit","account":"4000","amount":"9.00 USD"}]}"#,
    )
    .unwrap();
    let posted = f.ok(&["post", "--intent", "sale2.json", "--evidence", &f.evidence]);
    let entry_vid = text(data(&posted), "vid").to_string();
    std::fs::write(
        f.dir.join("sale3.json"),
        r#"{"idempotency_key":"sale-review-3","effective_date":"2026-03-13","legs":[{"side":"debit","account":"1000","amount":"11.00 USD"},{"side":"credit","account":"4000","amount":"11.00 USD"}]}"#,
    )
    .unwrap();
    let reviewed = f.ok(&[
        "post",
        "--intent",
        "sale3.json",
        "--evidence",
        &f.evidence,
        "--review-out",
        "sale3.review",
    ]);
    let review_digest = text(data(&reviewed), "review_digest").to_string();

    let (reader, _) = f.issue("batch5-reader", &["read"]);
    let (verifier, _) = f.issue("batch5-verifier", &["read", "verify"]);
    let (revoked_poster, revoked_commit) = f.issue("batch5-revoked", &["read", "post"]);
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &revoked_commit,
        "--yes",
        "--grant",
        "issue_capability",
    ]);

    // Human token holding post/verify/schema_change/issue_capability/close with --requires-dry-run.
    let dry_run_token = "batch5-dry-run.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch5-dry-run",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--op",
        "verify",
        "--grant",
        "verify",
        "--op",
        "schema_change",
        "--grant",
        "schema_change",
        "--op",
        "close",
        "--grant",
        "close",
        "--op",
        "issue_capability",
        "--grant",
        "issue_capability",
        "--requires-dry-run",
        "--out",
        dry_run_token,
        "--grant",
        "issue_capability",
    ]);

    // Agent token holding post (cannot post directly to trunk).
    let agent_token = "batch5-agent.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch5-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--out",
        agent_token,
        "--grant",
        "issue_capability",
    ]);

    // Period-scoped reader (only FY2026-P03) and pinned reader.
    let march_token = "batch5-march.token";
    let march = f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch5-march",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--period",
        "FY2026-P03",
        "--out",
        march_token,
        "--grant",
        "issue_capability",
    ]);
    let pin = f.head().to_string();
    let pinned_token = "batch5-pinned.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch5-pinned",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--known-at-most",
        &pin,
        "--out",
        pinned_token,
        "--grant",
        "issue_capability",
    ]);

    // This complete March entry is visible. A pin cannot authorize an entry
    // lookup at HEAD, even for the very same entry (see the matrix below).
    let owner = f.ok(&["entry", "show", &entry_vid]);
    let previous = f.head();
    let shown = f.ok(&["--token", march_token, "entry", "show", &entry_vid]);
    assert_eq!(data(&shown), data(&owner));
    assert_eq!(data(&shown).get("found"), Some(&Json::Bool(true)));
    assert_eq!(
        text(data(&shown), "entry_digest"),
        text(data(&posted), "entry_digest")
    );
    let before = f.head();
    assert_eq!(before, previous + 1);
    assert_eq!(number(shown.get("coordinate").unwrap(), "known_at"), before);
    let log = f.log(&[]);
    let events = log.get("events").and_then(Json::as_arr).unwrap();
    assert_eq!(events.len(), 1);
    let receipt = &events[0];
    assert_eq!(text(receipt, "command"), "entry show");
    assert_eq!(
        text(receipt, "capability"),
        text(data(&march), "commitment")
    );
    assert_eq!(number(receipt, "observed_at"), previous);
    assert_eq!(number(receipt, "recorded_at"), before);
    let zero_digest = "00".repeat(32);
    for (label, expected_exit, expected_needle, args) in [
        (
            "post --review read-only token refuses before file read",
            7,
            "post",
            vec![
                "--token",
                reader.as_str(),
                "post",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "post --review requires_dry_run without --dry-run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "post",
                "--review",
                "sale3.review",
                "--digest",
                review_digest.as_str(),
            ],
        ),
        (
            "post --review revoked token refuses before file read",
            7,
            "revoked",
            vec![
                "--token",
                revoked_poster.as_str(),
                "post",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "post --review agent without --dry-run refuses before file read",
            7,
            "Agent",
            vec![
                "--token",
                agent_token,
                "post",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "capability revoke requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "capability",
                "revoke",
                "--commitment",
                revoked_commit.as_str(),
                "--yes",
            ],
        ),
        (
            "close map requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "close",
                "map",
                "--route",
                "4000:1000",
                "--effective-from",
                "2026-01-01",
                "--key",
                "b6-map",
            ],
        ),
        (
            "close year-end direct requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-P03",
                "--key",
                "b6-close",
                "--yes",
            ],
        ),
        (
            "close year-end --review requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "close",
                "year-end",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
                "--yes",
            ],
        ),
        (
            "allocate --review requires_dry_run refuses before file read",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "allocate",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "allocate --intent requires_dry_run refuses before file read",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "allocate",
                "--intent",
                "does-not-exist.json",
            ],
        ),
        (
            "settle --review requires_dry_run refuses before file read",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "settle",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "settle --intent requires_dry_run refuses before file read",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "settle",
                "--intent",
                "does-not-exist.json",
            ],
        ),
        (
            "reverse --review requires_dry_run refuses before file read",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "reverse",
                "--review",
                "does-not-exist.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "event record requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec![
                "--token",
                dry_run_token,
                "event",
                "record",
                "--code",
                "EV-B6",
                "--kind",
                "sale",
                "--occurred-on",
                "2026-03-14",
                "--evidence",
                f.evidence.as_str(),
            ],
        ),
        (
            "recover projections host-only refuses pre-stamp on token",
            7,
            "not admitted by the launch-bound MCP command surface",
            vec!["--token", dry_run_token, "recover", "projections", "--yes"],
        ),
        (
            "recover outcomes requires_dry_run refuses pre-stamp",
            7,
            "requires_dry_run",
            vec!["--token", dry_run_token, "recover", "outcomes", "--yes"],
        ),
        (
            "explain entry period-scoped refuses pre-stamp",
            7,
            "`periods`",
            vec![
                "--token",
                march_token,
                "explain",
                "entry",
                entry_vid.as_str(),
            ],
        ),
        (
            "explain lineage period-scoped refuses pre-stamp",
            7,
            "`periods`",
            vec![
                "--token",
                march_token,
                "explain",
                "lineage",
                entry_vid.as_str(),
            ],
        ),
        (
            "explain evidence period-scoped refuses pre-stamp",
            7,
            "`periods`",
            vec![
                "--token",
                march_token,
                "explain",
                "evidence",
                entry_vid.as_str(),
            ],
        ),
        (
            "explain period out-of-scope refuses pre-stamp",
            7,
            "`periods`",
            vec!["--token", march_token, "explain", "period", "FY2026-P04"],
        ),
        (
            "explain register out-of-scope refuses pre-stamp",
            7,
            "`periods`",
            vec![
                "--token",
                march_token,
                "explain",
                "register",
                "1000",
                "--period",
                "FY2026-P04",
            ],
        ),
        (
            "entry show at HEAD with pinned token refuses pre-stamp",
            7,
            "`known_at`",
            vec!["--token", pinned_token, "entry", "show", entry_vid.as_str()],
        ),
        (
            "trace --render period-scoped refuses pre-stamp",
            7,
            "`periods`",
            vec![
                "--token",
                march_token,
                "trace",
                "libr",
                "--account",
                "1000",
                "--source",
                entry_vid.as_str(),
                "--render",
                "md",
            ],
        ),
        (
            "explain entry pinned token refuses pre-stamp",
            7,
            "`known_at`",
            vec![
                "--token",
                pinned_token,
                "explain",
                "entry",
                entry_vid.as_str(),
            ],
        ),
        (
            "explain register pinned token at pin refuses pre-stamp",
            7,
            "`known_at`",
            vec![
                "--token",
                pinned_token,
                "explain",
                "register",
                "1000",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                pin.as_str(),
            ],
        ),
        (
            "verify export part370 missing package commits no AccessEvent",
            2,
            "does not exist",
            vec![
                "--token",
                verifier.as_str(),
                "verify",
                "export",
                "part370",
                "missing-part370-dir",
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert!(
            text(data(&refused), "message").contains(expected_needle),
            "{label}: expected `{expected_needle}` in {}",
            refused.render()
        );
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on refusal"
        );
    }
    assert_eq!(f.log(&[]), log);
}

/// Batch 5 fresh-eyes regressions: explicit `head + 1` on `access log --since`,
/// `statement lint`, `statement diff --after`, `verify fx-conversion|usage|periods|search`,
/// `search`, `open-items` (plain & `--certify`), `gl detail --certify`,
/// `explain lineage|register`, and `procedure run` must all refuse before a
/// bound `AccessEvent` advances HEAD.
#[test]
fn batch5_future_known_at_and_since_refuse_before_access_event() {
    let f = Fixture::new();
    std::fs::write(
        f.dir.join("sale-b5.json"),
        r#"{"idempotency_key":"sale-b5","effective_date":"2026-03-14","legs":[{"side":"debit","account":"1000","amount":"4.00 USD"},{"side":"credit","account":"4000","amount":"4.00 USD"}]}"#,
    )
    .unwrap();
    let posted = f.ok(&[
        "post",
        "--intent",
        "sale-b5.json",
        "--evidence",
        &f.evidence,
    ]);
    let entry_vid = text(data(&posted), "vid").to_string();
    let (auditor, _) = f.issue("batch5-auditor", &["read", "verify", "produce"]);

    let before = f.head();
    let future = (before + 1).to_string();
    for (label, expected_exit, args) in [
        (
            "access log --since head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "access",
                "log",
                "--since",
                future.as_str(),
            ],
        ),
        (
            "statement lint --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "statement",
                "lint",
                "--definition",
                "balance-sheet",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "statement diff --after head+1",
            3,
            vec![
                "--token",
                auditor.as_str(),
                "statement",
                "diff",
                "--definition",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--before",
                "1",
                "--after",
                future.as_str(),
            ],
        ),
        (
            "verify fx-conversion --as-known-at head+1",
            3,
            vec![
                "--token",
                auditor.as_str(),
                "verify",
                "fx-conversion",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "verify usage --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "verify",
                "usage",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "verify periods --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "verify",
                "periods",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "verify approvals --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "verify",
                "approvals",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "verify search --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "verify",
                "search",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "search --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "search",
                "sale",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "open-items --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "open-items",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "open-items --certify --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "open-items",
                "--certify",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "gl detail --certify --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "gl",
                "detail",
                "--account",
                "1000",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
                "--certify",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "explain lineage --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "explain",
                "lineage",
                entry_vid.as_str(),
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "explain register --as-known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "explain",
                "register",
                "1000",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "procedure run --known-at head+1",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "procedure",
                "run",
                "jet.round_amounts",
                "--known-at",
                future.as_str(),
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on future seq"
        );
    }
}

#[test]
fn batch7_clean_surface_pre_access_and_scope_regressions() {
    let f = Fixture::new();
    let (reader, _) = f.issue("batch7-reader", &["read"]);
    let (auditor, _) = f.issue("batch7-auditor", &["read", "produce", "verify"]);
    let (controller, _) = f.issue("batch7-controller", &["read", "post", "close"]);
    let march_token = "batch7-march.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch7-march",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--period",
        "FY2026-P03",
        "--out",
        march_token,
        "--grant",
        "issue_capability",
    ]);

    let pin_seq = f.head();
    let pin = pin_seq.to_string();
    let (full_bank, _) = f.issue("batch7-bank", &["read", "reconcile"]);
    let (dry_run_approver, _) = (
        "batch7-dry-run-approver.token",
        f.ok(&[
            "capability",
            "issue",
            "--holder",
            "batch7-dry-run-approver",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "read",
            "--op",
            "post",
            "--grant",
            "post",
            "--op",
            "close",
            "--grant",
            "close",
            "--op",
            "approve",
            "--grant",
            "approve",
            "--requires-dry-run",
            "--out",
            "batch7-dry-run-approver.token",
            "--grant",
            "issue_capability",
        ]),
    );
    let agent_token = "batch7-agent.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch7-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--out",
        agent_token,
        "--grant",
        "issue_capability",
    ]);
    let pinned_bank = "batch7-pinned-bank.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch7-pinned-bank",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "reconcile",
        "--grant",
        "reconcile",
        "--known-at-most",
        &pin,
        "--out",
        pinned_bank,
        "--grant",
        "issue_capability",
    ]);
    // Issuing later tokens advanced HEAD past `pin_seq`.
    let before = f.head();
    assert!(before > pin_seq, "expected HEAD {before} > pin {pin_seq}");
    let future = (before + 1).to_string();
    let zero_digest = "00".repeat(32);
    std::fs::write(f.dir.join("corrupt.review"), b"not-a-valid-review").unwrap();

    for (label, expected_exit, args) in [
        (
            "verify close without Op::Verify refuses future seq without leaking head or logging",
            7,
            vec![
                "--token",
                reader.as_str(),
                "verify",
                "close",
                "FY2026",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "verify close without Op::Verify refuses without logging AccessEvent",
            7,
            vec!["--token", reader.as_str(), "verify", "close", "FY2026"],
        ),
        (
            "close year-end --review missing file on --dry-run does not log AccessEvent",
            2,
            vec![
                "--token",
                controller.as_str(),
                "close",
                "year-end",
                "--review",
                "missing-close.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "close step --dry-run missing --key/--reason does not log AccessEvent",
            2,
            vec![
                "--token",
                controller.as_str(),
                "close",
                "step",
                "--run",
                "missing-run",
                "--task",
                "close",
                "--dry-run",
            ],
        ),
        (
            "diff --from head+1 refuses instead of self-satisfying via its own AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "diff",
                "--from",
                future.as_str(),
                "--period",
                "FY2026-P03",
            ],
        ),
        (
            "diff --from 1 --to head+1 refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "diff",
                "--from",
                "1",
                "--to",
                future.as_str(),
                "--period",
                "FY2026-P03",
            ],
        ),
        (
            "diff inverted range --from head --to 1 refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "diff",
                "--from",
                pin.as_str(),
                "--to",
                "1",
                "--period",
                "FY2026-P03",
            ],
        ),
        (
            "diff invalid --as-of refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "diff",
                "--from",
                "1",
                "--as-of",
                "not-a-date",
            ],
        ),
        (
            "statement regulatory scoped token refuses periods caveat before AccessEvent",
            7,
            vec![
                "--token",
                march_token,
                "statement",
                "regulatory",
                "--form",
                "041",
                "--schedule",
                "RC",
                "--quarter",
                "2026Q1",
                "--for",
                "FY2026-P03",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "statement regulatory unscoped token rejects future known-at before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "statement",
                "regulatory",
                "--form",
                "041",
                "--schedule",
                "RC",
                "--quarter",
                "2026Q1",
                "--for",
                "FY2026-P03",
                "--as-known-at",
                future.as_str(),
            ],
        ),
        (
            "statement lint missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "statement",
                "lint",
                "--file",
                "does-not-exist.toml",
            ],
        ),
        (
            "tb --dimension invalid --as-of refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "tb",
                "--dimension",
                "entity=HQ",
                "--as-of",
                "not-a-date",
            ],
        ),
        (
            "query malformed AS KNOWN AT instant refuses before AccessEvent",
            2,
            vec![
                "--token",
                auditor.as_str(),
                "query",
                "MATCH (e:Entry) RETURN e.vid AS KNOWN AT 'not-a-timestamp'",
            ],
        ),
        (
            "close year-end --review without --yes refuses requires_dry_run before file read",
            7,
            vec![
                "--token",
                dry_run_approver,
                "close",
                "year-end",
                "--review",
                "missing-close.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "approve --review refuses requires_dry_run before file read",
            7,
            vec![
                "--token",
                dry_run_approver,
                "approve",
                "--review",
                "missing-approve.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "allocate approve refuses requires_dry_run before file read",
            7,
            vec![
                "--token",
                dry_run_approver,
                "allocate",
                "approve",
                "--review",
                "missing-alloc.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "settle approve refuses requires_dry_run before file read",
            7,
            vec![
                "--token",
                dry_run_approver,
                "settle",
                "approve",
                "--review",
                "missing-settle.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "commit --plan refuses Agent before file read",
            7,
            vec!["--token", agent_token, "commit", "--plan", "missing.plan"],
        ),
        (
            "commit --plan refuses read-only token before file read",
            7,
            vec![
                "--token",
                reader.as_str(),
                "commit",
                "--plan",
                "missing.plan",
            ],
        ),
        (
            "allocate --review corrupt bytes on --dry-run refuses before AccessEvent",
            2,
            vec![
                "--token",
                controller.as_str(),
                "allocate",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "settle --review corrupt bytes on --dry-run refuses before AccessEvent",
            2,
            vec![
                "--token",
                controller.as_str(),
                "settle",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "verify projections refuses token without Op::Verify before AccessEvent",
            7,
            vec!["--token", reader.as_str(), "verify", "projections"],
        ),
        (
            "verify availability refuses token without Op::Verify before AccessEvent",
            7,
            vec!["--token", reader.as_str(), "verify", "availability"],
        ),
        (
            "verify open-items refuses token without Op::Verify before AccessEvent",
            7,
            vec!["--token", reader.as_str(), "verify", "open-items"],
        ),
        (
            "bank history refuses pinned token pre-stamp",
            7,
            vec![
                "--token",
                pinned_bank,
                "bank",
                "history",
                "--as-known-at",
                pin.as_str(),
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on refusal/usage error"
        );
    }

    // Explicit `--as-known-at <pin>` on bank history stays at `pin`, never HEAD.
    let (exit, ok_hist) = f.run(&[
        "--token",
        &full_bank,
        "bank",
        "history",
        "--as-known-at",
        &pin,
    ]);
    assert_eq!(exit, 0, "bank history at pin: {}", ok_hist.render());
    let coord = ok_hist.get("coordinate").expect("bank history coordinate");
    assert_eq!(
        number(coord, "known_at"),
        pin_seq,
        "bank history must stay at pin {pin_seq}: {}",
        ok_hist.render()
    );

    // Explicit `--as-known-at <pin>` on bank reconciliation stays at `pin`, never HEAD.
    let (exit, recon) = f.run(&[
        "--token",
        &full_bank,
        "bank",
        "reconciliation",
        "--import",
        &zero_digest,
        "--as-known-at",
        &pin,
    ]);
    assert_eq!(exit, 0, "bank reconciliation at pin: {}", recon.render());
    let recon_coord = recon
        .get("coordinate")
        .expect("bank reconciliation coordinate");
    assert_eq!(
        number(recon_coord, "known_at"),
        pin_seq,
        "bank reconciliation leaked HEAD instead of pin {pin_seq}: {}",
        recon.render()
    );
}

/// Batch 8 regressions:
/// - `fx routes set`, `fx revalue` (review + direct + `--draft`), `chart lot-policy set`,
///   `dispose`, `schedule asset create`, and `depreciate`/`amortize` enforce
///   `admit_direct_write` (`requires_dry_run`) and `AgentOnTrunk` (`FA-REF-013`) in both
///   unbound `--token` and bound `LaunchAuthority` modes BEFORE reading review files or
///   logging an `AccessEvent`.
/// - Corrupt/missing reviews on those surfaces refuse inside `open_admitted` with zero
///   `AccessEvent`.
/// - `rule check`, `rule propose`, `rule test`, `fx customs-basis`, `fx purchase`, and
///   `scenario diff --certificate-out <existing>` refuse missing/existing files inside
///   `open_admitted` with zero `AccessEvent`.
#[test]
fn batch8_fx_lot_asset_rule_and_scenario_pre_access_regressions() {
    let f = Fixture::new();
    let (controller, _) = f.issue(
        "batch8-controller",
        &[
            "read",
            "post",
            "reconcile",
            "schema_change",
            "rule_change",
            "produce",
            "approve",
            "witness",
        ],
    );
    let (reader, _) = f.issue("batch8-reader", &["read"]);
    let dry_run_token = "batch8-dry-run.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch8-dry-run",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--op",
        "schema_change",
        "--grant",
        "schema_change",
        "--op",
        "rule_change",
        "--grant",
        "rule_change",
        "--op",
        "produce",
        "--grant",
        "produce",
        "--op",
        "approve",
        "--grant",
        "approve",
        "--requires-dry-run",
        "--out",
        dry_run_token,
        "--grant",
        "issue_capability",
    ]);
    let agent_token = "batch8-agent.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch8-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--out",
        agent_token,
        "--grant",
        "issue_capability",
    ]);
    let zero_digest = "00".repeat(32);
    let rate_doc = format!("D:{zero_digest}");
    std::fs::write(f.dir.join("corrupt.review"), b"not-a-valid-review").unwrap();
    std::fs::write(f.dir.join("existing.cert"), b"already-here").unwrap();
    std::fs::write(f.dir.join("malformed.json"), b"{not valid json").unwrap();

    let before = f.head();

    for (label, expected_exit, expected_needle, args) in [
        (
            "fx routes set refuses requires_dry_run pre-stamp",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "fx",
                "routes",
                "set",
                "--route",
                "1000:1000:4000",
                "--effective-from",
                "2026-01-01",
                "--key",
                "b8-fx-routes",
            ],
        ),
        (
            "fx revalue --review refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "fx revalue --review --draft refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
                "--draft",
                "b8-draft",
            ],
        ),
        (
            "fx revalue --review refuses AgentOnTrunk before file read",
            7,
            Some("FA-REF-013"),
            vec![
                "--token",
                agent_token,
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "fx revalue direct trunk refuses requires_dry_run pre-stamp",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "fx",
                "revalue",
                "--period",
                "FY2026-P03",
                "--account",
                "1000",
                "--rate",
                rate_doc.as_str(),
                "--key",
                "b8-fx-direct",
            ],
        ),
        (
            "fx revalue direct trunk refuses AgentOnTrunk pre-stamp",
            7,
            Some("FA-REF-013"),
            vec![
                "--token",
                agent_token,
                "fx",
                "revalue",
                "--period",
                "FY2026-P03",
                "--account",
                "1000",
                "--rate",
                rate_doc.as_str(),
                "--key",
                "b8-fx-direct-agent",
            ],
        ),
        (
            "fx revalue --review corrupt bytes on --dry-run refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "fx",
                "revalue",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "chart lot-policy set --review refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "chart",
                "lot-policy",
                "set",
                "--review",
                "missing-policy.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "chart lot-policy set --review corrupt bytes refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "chart",
                "lot-policy",
                "set",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "dispose --review refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "dispose",
                "--review",
                "missing-dispose.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "dispose --review refuses AgentOnTrunk before file read",
            7,
            Some("FA-REF-013"),
            vec![
                "--token",
                agent_token,
                "dispose",
                "--review",
                "missing-dispose.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "dispose --review corrupt bytes on --dry-run refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "dispose",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "schedule asset create --review refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "schedule",
                "asset",
                "create",
                "b8-sched",
                "--review",
                "missing-sched.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "schedule asset create --review corrupt bytes refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "schedule",
                "asset",
                "create",
                "b8-sched",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "depreciate --review refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "depreciate --review --draft refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
                "--draft",
                "b8-draft",
            ],
        ),
        (
            "depreciate --review refuses AgentOnTrunk before file read",
            7,
            Some("FA-REF-013"),
            vec![
                "--token",
                agent_token,
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "amortize --review corrupt bytes on --dry-run refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "amortize",
                "--review",
                "corrupt.review",
                "--digest",
                zero_digest.as_str(),
                "--dry-run",
            ],
        ),
        (
            "rule check missing file refuses before AccessEvent",
            2,
            None,
            vec!["--token", reader.as_str(), "rule", "check", "missing.rule"],
        ),
        (
            "rule propose missing file refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "rule",
                "propose",
                "missing.rule",
            ],
        ),
        (
            "rule test host-only refuses pre-stamp on token",
            7,
            Some("not admitted by the launch-bound MCP command surface"),
            vec![
                "--token",
                reader.as_str(),
                "rule",
                "test",
                "missing.rule",
                "--golden",
                "missing.toml",
            ],
        ),
        (
            "fx customs-basis missing file refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                reader.as_str(),
                "fx",
                "customs-basis",
                "--from-json",
                "missing.json",
            ],
        ),
        (
            "fx purchase malformed JSON refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "fx",
                "purchase",
                "--from-json",
                "malformed.json",
            ],
        ),
        (
            "scenario diff existing --certificate-out refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "scenario",
                "diff",
                "b8-scenario",
                "--period",
                "FY2026-P03",
                "--certificate-out",
                "existing.cert",
            ],
        ),
        (
            "finding replay missing workpaper refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                reader.as_str(),
                "finding",
                "replay",
                "missing.workpaper",
            ],
        ),
        (
            "finding review --file missing refuses requires_dry_run before file read",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "finding",
                "review",
                "--certificate",
                zero_digest.as_str(),
                "--file",
                "missing-reviews.json",
            ],
        ),
        (
            "finding review --file missing refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "finding",
                "review",
                "--certificate",
                zero_digest.as_str(),
                "--file",
                "missing-reviews.json",
            ],
        ),
        (
            "finding record refuses requires_dry_run pre-stamp",
            7,
            Some("requires_dry_run"),
            vec![
                "--token",
                dry_run_token,
                "finding",
                "record",
                "jet.round_amounts",
            ],
        ),
        (
            "checkpoint witness host-only refuses pre-stamp on token",
            7,
            Some("not admitted by the launch-bound MCP command surface"),
            vec![
                "--token",
                controller.as_str(),
                "checkpoint",
                "witness",
                "--key",
                "missing-witness.key",
                "--out",
                "existing.cert",
            ],
        ),
        (
            "bank import missing file refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "bank",
                "import",
                "missing-statement.csv",
                "--bank-format",
                "csv",
                "--account",
                "1000",
            ],
        ),
        (
            "bank import missing layout file refuses before AccessEvent",
            2,
            None,
            vec![
                "--token",
                controller.as_str(),
                "bank",
                "import",
                "missing-statement.csv",
                "--bank-format",
                "csv",
                "--account",
                "1000",
                "--layout",
                "missing-layout.json",
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        if let Some(needle) = expected_needle {
            assert!(
                refused.render().contains(needle),
                "{label} expected `{needle}` in: {}",
                refused.render()
            );
        }
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on refusal/usage error"
        );
    }

    // Bound-authority (`admit_bound_command`) must enforce the same pre-open refusals.
    let dry_run_cap =
        fa_policy::CapabilityToken::decode(&std::fs::read(f.dir.join(dry_run_token)).unwrap())
            .unwrap();
    let dry_run_auth = LaunchAuthority::from_operator_token(f.dir.join("book"), None, &dry_run_cap)
        .unwrap()
        .with_files(Some(f.dir.clone()))
        .unwrap();
    let agent_cap =
        fa_policy::CapabilityToken::decode(&std::fs::read(f.dir.join(agent_token)).unwrap())
            .unwrap();
    let agent_auth = LaunchAuthority::from_operator_token(f.dir.join("book"), None, &agent_cap)
        .unwrap()
        .with_files(Some(f.dir.clone()))
        .unwrap();

    for (label, auth, needle, args) in [
        (
            "bound fx revalue --review refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound fx revalue --review --draft refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
                "--draft",
                "b8-draft",
            ],
        ),
        (
            "bound dispose --review refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "dispose",
                "--review",
                "missing-dispose.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound depreciate --review refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound depreciate --review --draft refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
                "--draft",
                "b8-draft",
            ],
        ),
        (
            "bound chart lot-policy set --review refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "chart",
                "lot-policy",
                "set",
                "--review",
                "missing-policy.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound schedule asset create --review refuses requires_dry_run pre-open",
            &dry_run_auth,
            "requires_dry_run",
            vec![
                "schedule",
                "asset",
                "create",
                "b8-sched",
                "--review",
                "missing-sched.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound fx revalue --review refuses AgentOnTrunk pre-open",
            &agent_auth,
            "FA-REF-013",
            vec![
                "fx",
                "revalue",
                "--review",
                "missing-fx.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound dispose --review refuses AgentOnTrunk pre-open",
            &agent_auth,
            "FA-REF-013",
            vec![
                "dispose",
                "--review",
                "missing-dispose.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "bound depreciate --review refuses AgentOnTrunk pre-open",
            &agent_auth,
            "FA-REF-013",
            vec![
                "depreciate",
                "--review",
                "missing-dep.review",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
    ] {
        let (exit, refused) = f.bound(auth, &args, None);
        assert_eq!(exit, 7, "{label}: {}", refused.render());
        assert!(
            refused.render().contains(needle),
            "{label} expected `{needle}` in: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on refusal"
        );
    }
}

/// Batch 9 regressions (fa-7dw + Doctrine 8):
/// Across all remaining `open_admitted` handlers in `fa-cli`, caller-supplied
/// input files, `--sign-key` files, and book-unit balance/unit validations must
/// execute inside `open_admitted` AFTER authority checks so:
/// 1. Authorized external callers with missing/invalid files, keys, or units
///    never commit a spurious `AccessEvent` or stamp the book coordinate.
/// 2. Unauthorized callers still fail with exit 7 before any file or key probe.
#[test]
fn batch9_input_and_key_validation_precedes_access_event() {
    let f = Fixture::new();
    let (operator, _) = f.issue(
        "batch9-operator",
        &[
            "read",
            "post",
            "approve",
            "produce",
            "restate",
            "reconcile",
            "rule_change",
            "migrate",
        ],
    );
    let (reader, _) = f.issue("batch9-reader", &["read"]);
    let zero_digest = "0".repeat(64);
    let proposals_json = format!(r#"["{zero_digest}"]"#);
    let before = f.head();

    for (label, expected_exit, args) in [
        (
            "case rehearse missing certificate refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "case",
                "rehearse",
                "1",
                "--certificate",
                "missing-rehearse.cert",
            ],
        ),
        (
            "cash-policy define missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "cash-policy",
                "define",
                "--file",
                "missing-cash-policy.json",
                "--policy-version",
                "1",
                "--from",
                "2026-01-01",
            ],
        ),
        (
            "fx rate add missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "fx",
                "rate",
                "add",
                "--from-json",
                "missing-fx-rate.json",
            ],
        ),
        (
            "rule landed-cost missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "rule",
                "landed-cost",
                "--from-json",
                "missing-landed-cost.json",
            ],
        ),
        (
            "adjustment propose missing intent refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "adjustment",
                "propose",
                "--engagement",
                "E1",
                "--intent",
                "missing-adjustment.json",
            ],
        ),
        (
            "subledger detail missing input refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "subledger",
                "detail",
                "--input",
                "missing-subledger.json",
            ],
        ),
        (
            "procedure calibrate missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "procedure",
                "calibrate",
                "jet.round_amounts@1",
                "--parameter",
                "min_amount",
                "--file",
                "missing-cal.json",
            ],
        ),
        (
            "migrate open missing intent refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "migrate",
                "open",
                "--intent",
                "missing-migrate-open.json",
            ],
        ),
        (
            "migrate import prepare missing intent refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "migrate",
                "import",
                "--action",
                "prepare",
                "--intent",
                "missing-migrate-import.json",
            ],
        ),
        (
            "approve single missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "approve",
                "--proposal",
                zero_digest.as_str(),
                "--sign-key",
                "missing-approve.key",
            ],
        ),
        (
            "approve group missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "approve",
                "--proposals",
                proposals_json.as_str(),
                "--sign-key",
                "missing-group.key",
            ],
        ),
        (
            "exhibit mark missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "exhibit",
                "mark",
                f.evidence.as_str(),
                "--label",
                "EX-1",
                "--matter",
                "M1",
                "--sign-key",
                "missing-exhibit.key",
            ],
        ),
        (
            "document attest review missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "attest",
                "review",
                f.evidence.as_str(),
                "--sign-key",
                "missing-review.key",
            ],
        ),
        (
            "document attest confirmed unknown balance unit refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "attest",
                "confirmed",
                f.evidence.as_str(),
                "--as-of",
                "2026-03-10",
                "--party",
                "P1",
                "--balance",
                "5.00 BOGUS",
            ],
        ),
        (
            "document attest represented missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "attest",
                "represented",
                f.evidence.as_str(),
                "--as-of",
                "2026-03-10",
                "--claim",
                "all liabilities disclosed",
                "--sign-key",
                "missing-rep.key",
            ],
        ),
        (
            "document attest register-equals unknown --unit refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "attest",
                "register-equals",
                "--account",
                "1000",
                "--period",
                "FY2026-P03",
                "--unit",
                "BOGUS",
            ],
        ),
        (
            "assert-balance unknown balance unit refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "assert-balance",
                "--account",
                "1000",
                "--period",
                "FY2026-P03",
                "--balance",
                "5.00 BOGUS",
            ],
        ),
        (
            "assert-balance missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "assert-balance",
                "--account",
                "1000",
                "--period",
                "FY2026-P03",
                "--balance",
                "5.00 USD",
                "--sign-key",
                "missing-assert.key",
            ],
        ),
        // Doctrine 8: unauthorized callers still refuse with exit 7 before file/key probes.
        (
            "unauthorized approve refuses exit 7 before missing --sign-key probe",
            7,
            vec![
                "--token",
                reader.as_str(),
                "approve",
                "--proposal",
                zero_digest.as_str(),
                "--sign-key",
                "missing-unauth.key",
            ],
        ),
        (
            "unauthorized assert-balance refuses exit 7 before unknown unit probe",
            7,
            vec![
                "--token",
                reader.as_str(),
                "assert-balance",
                "--account",
                "1000",
                "--period",
                "FY2026-P03",
                "--balance",
                "5.00 BOGUS",
            ],
        ),
        (
            "unauthorized cash-policy define refuses exit 7 before missing file probe",
            7,
            vec![
                "--token",
                reader.as_str(),
                "cash-policy",
                "define",
                "--file",
                "missing-unauth-policy.json",
                "--policy-version",
                "1",
                "--from",
                "2026-01-01",
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on failure"
        );
    }
}

/// Batch 10 regressions (fa-7dw + Doctrine 8):
#[test]
fn recurring_schedule_selectors_refuse_before_access_event() {
    let f = Fixture::with_book_args(&["--time-zone", "UTC"]);
    let (operator, _) = f.issue("rent-planner", &["read", "post"]);
    std::fs::write(
        f.dir.join("recurring.json"),
        format!(
            r#"{{"idempotency_key":"monthly-sale","effective_date":"2026-03-10","evidence":["{}"],"legs":[{{"side":"debit","account":"1000","amount":"5.00 USD"}},{{"side":"credit","account":"4000","amount":"5.00 USD"}}]}}"#,
            f.evidence
        ),
    )
    .unwrap();
    let prepare = [
        "--token",
        operator.as_str(),
        "schedule",
        "recurring",
        "create",
        "monthly-sale",
        "--dry-run",
        "--template",
        "recurring.json",
    ];
    let policy = Some("ClampToMonthEnd");
    let cadence = Some("1");
    let before = f.head();
    let invalid: [(_, _, _, &[_]); 7] = [
        ("--every-months", None, policy, &[]),
        ("--every-months", Some("zero"), policy, &[]),
        ("--every-months", Some("0"), policy, &[]),
        ("--month-end", cadence, None, &[]),
        ("--month-end", cadence, Some("guess"), &[]),
        ("--end", cadence, policy, &["--end", "2026-02-30"]),
        ("--plan-out", cadence, policy, &["--plan-out", "-"]),
    ];
    for (flag, cadence, policy, extra) in invalid {
        let mut args = prepare.to_vec();
        if let Some(cadence) = cadence {
            args.extend(["--every-months", cadence]);
        }
        if let Some(policy) = policy {
            args.extend(["--month-end", policy]);
        }
        args.extend_from_slice(extra);
        let (status, refused) = f.run(&args);
        assert_eq!(status, 2, "{args:?}: {}", refused.render());
        assert!(refused.render().contains(flag), "{}", refused.render());
        assert_eq!(f.head(), before, "{args:?} recorded an AccessEvent");
        assert_eq!(refused.get("book"), Some(&Json::Null));
        assert_eq!(refused.get("coordinate"), Some(&Json::Null));
    }
    let prepared = f.ok(&[
        &prepare[..],
        &["--every-months", "1", "--month-end", "ClampToMonthEnd"],
    ]
    .concat());
    assert_eq!(text(&prepared, "event"), "recurring_plan");
    assert_eq!(
        f.head(),
        before + 1,
        "admitted preview records one AccessEvent"
    );
}

/// Plan/review/object/key readers hidden behind helper wrappers (`read_plan_bytes`,
/// `read_review_bytes`, `read_object`, `load_principal_key_from_files`) and
/// `schedule asset|recurring create` must validate inputs inside `open_admitted`
/// after authority checks so missing/invalid files, keys, or flags never commit
/// an `AccessEvent`, while unauthorized/Agent/`--requires-dry-run` callers refuse
/// with exit 7 before probing host files.
#[test]
fn batch10_plan_object_and_key_readers_precede_access_event() {
    let f = Fixture::new();
    let (operator, _) = f.issue(
        "batch10-operator",
        &[
            "read",
            "post",
            "approve",
            "close",
            "hold",
            "rule_change",
            "schema_change",
            "migrate",
        ],
    );
    let (reader, _) = f.issue("batch10-reader", &["read"]);
    let agent_token = "batch10-agent.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch10-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--out",
        agent_token,
        "--grant",
        "issue_capability",
    ]);
    let dry_run_token = "batch10-dry-run.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "batch10-dry-run",
        "--profile",
        "human",
        "--op",
        "read",
        "--grant",
        "read",
        "--op",
        "post",
        "--grant",
        "post",
        "--requires-dry-run",
        "--out",
        dry_run_token,
        "--grant",
        "issue_capability",
    ]);

    let zero_digest = "0".repeat(64);
    let zero_vid = "0".repeat(32);
    let before = f.head();

    for (label, expected_exit, args) in [
        (
            "cash-policy activate missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "cash-policy",
                "activate",
                "--plan",
                "missing-cp.plan",
                "--digest",
                zero_digest.as_str(),
            ],
        ),
        (
            "statement activate missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "statement",
                "activate",
                "--plan",
                "missing-stmt.plan",
            ],
        ),
        (
            "statement issue missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "statement",
                "issue",
                "--plan",
                "missing-issue.plan",
            ],
        ),
        (
            "rule activate missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "rule",
                "activate",
                "--plan",
                "missing-rule.plan",
            ],
        ),
        (
            "document hold release missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "hold",
                "release",
                zero_vid.as_str(),
                "--plan",
                "missing-hold.plan",
            ],
        ),
        (
            "document retention activate missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "retention",
                "activate",
                "--plan",
                "missing-ret.plan",
            ],
        ),
        (
            "document retention activate missing floor refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "document",
                "retention",
                "activate",
                "--authority",
                f.evidence.as_str(),
                "--scope",
                "all",
            ],
        ),
        (
            "migrate stage missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "migrate",
                "stage",
                "--plan",
                "missing-stage.plan",
            ],
        ),
        (
            "migrate stage missing intent refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "migrate",
                "stage",
                "--intent",
                "missing-stage.json",
            ],
        ),
        (
            "migrate finalize missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "migrate",
                "finalize",
                "--plan",
                "missing-fin.plan",
            ],
        ),
        (
            "party add missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "party",
                "add",
                "missing-party.json",
            ],
        ),
        (
            "instrument add missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "instrument",
                "add",
                "missing-inst.json",
            ],
        ),
        (
            "instrument profile missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "instrument",
                "profile",
                "missing-prof.json",
            ],
        ),
        (
            "entity add missing file refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "entity",
                "add",
                "missing-ent.json",
            ],
        ),
        (
            "principal key add missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "principal",
                "key",
                "add",
                "--sign-key",
                "missing-pk.key",
            ],
        ),
        (
            "principal key retire missing --sign-key refuses before AccessEvent",
            4,
            vec![
                "--token",
                operator.as_str(),
                "principal",
                "key",
                "retire",
                "--sign-key",
                "missing-retire.key",
            ],
        ),
        (
            "schedule recurring create missing plan refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "schedule",
                "recurring",
                "create",
                "rent",
                "--plan",
                "missing-rec.plan",
            ],
        ),
        (
            "schedule recurring create --dry-run missing template refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "schedule",
                "recurring",
                "create",
                "rent",
                "--dry-run",
                "--template",
                "missing-rec.json",
            ],
        ),
        (
            "schedule asset create invalid --acquisition refuses before AccessEvent",
            2,
            vec![
                "--token",
                operator.as_str(),
                "schedule",
                "asset",
                "create",
                "dep1",
                "--review-only",
                "--acquisition",
                "not-a-vid",
            ],
        ),
        // Doctrine 8: Agent, --requires-dry-run, and unauthorized callers refuse exit 7 pre-probe.
        (
            "Agent schedule recurring create --plan refuses FA-REF-013 before probe",
            7,
            vec![
                "--token",
                agent_token,
                "schedule",
                "recurring",
                "create",
                "rent",
                "--plan",
                "missing-agent-rec.plan",
            ],
        ),
        (
            "requires_dry_run schedule recurring create --plan refuses exit 7 before probe",
            7,
            vec![
                "--token",
                dry_run_token,
                "schedule",
                "recurring",
                "create",
                "rent",
                "--plan",
                "missing-dry-rec.plan",
            ],
        ),
        (
            "unauthorized party add refuses exit 7 before missing file probe",
            7,
            vec![
                "--token",
                reader.as_str(),
                "party",
                "add",
                "missing-unauth-party.json",
            ],
        ),
        (
            "unauthorized rule activate refuses exit 7 before missing plan probe",
            7,
            vec![
                "--token",
                reader.as_str(),
                "rule",
                "activate",
                "--plan",
                "missing-unauth-rule.plan",
            ],
        ),
    ] {
        let (exit, refused) = f.run(&args);
        assert_eq!(exit, expected_exit, "{label}: {}", refused.render());
        assert_eq!(
            refused.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {}",
            refused.render()
        );
        assert_eq!(
            refused.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            refused.render()
        );
        assert_eq!(
            f.head(),
            before,
            "{label} must not log AccessEvent on failure"
        );
    }
}
