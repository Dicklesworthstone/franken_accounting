//! Launch-bound CLI admission is checked before input files or the book are
//! observed. A plan-output argument does not confer commit authority.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Books, Captured, Files, Stdin, run_with_authority};
use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

#[path = "../../fa/tests/support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

fn book_head(book: &fa::Book) -> fgdb_types::CommitSeq {
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&read_cap).unwrap().unwrap()
}

fn fixture() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fa-authority-cli-{}-{id}", std::process::id()));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained fixture {}: {error}", path.display()),
        }
    }
}

fn authority(profile: LaunchProfile, grants: &[&str]) -> LaunchAuthority {
    LaunchAuthority::new(
        fixture().join("missing-book"),
        None,
        "bound-7",
        profile,
        grants,
    )
    .expect("launch authority")
}

fn run(authority: &LaunchAuthority, argv: &[&str]) -> (u8, Captured) {
    let argv: Vec<String> = argv.iter().map(|value| (*value).to_string()).collect();
    run_with_authority(
        &argv,
        Books::Dir,
        Files {
            cwd: None,
            stdin: Stdin::Missing,
        },
        authority,
        true,
    )
}

fn event(authority: &LaunchAuthority, out: &Captured) -> Json {
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{out:?}");
    registry()
        .expect("verbs.toml")
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("{error}\n{out:?}"));
    let event = json::parse(lines[0]).expect("robot JSON");
    assert_eq!(
        event.get("authority"),
        Some(&authority.envelope_json()),
        "{out:?}"
    );
    event
}

fn refused_before_open(authority: &LaunchAuthority, argv: &[&str], refusal: &str) {
    let (exit, out) = run(authority, argv);
    assert_eq!(exit, 7, "argv={argv:?}\n{out:?}");
    let event = event(authority, &out);
    assert_eq!(event.get("event").and_then(Json::as_str), Some("error"));
    assert_eq!(event.get("book"), Some(&Json::Null), "{out:?}");
    assert_eq!(event.get("coordinate"), Some(&Json::Null), "{out:?}");
    assert_eq!(
        event
            .get("data")
            .and_then(|data| data.get("refusal_id"))
            .and_then(Json::as_str),
        Some(refusal),
        "argv={argv:?}\n{out:?}"
    );
    assert!(
        !authority.book().exists(),
        "preflight must not create a book"
    );
}

/// The typed documents post through fa post's own path, so an Agent launch
/// may rehearse them (--dry-run), plan them into a draft or run them in a
/// scenario, but never post them to trunk: the MCP surface refuses that
/// before any argument file or the book is read.
#[test]
fn an_agent_launch_rehearses_typed_documents_but_never_posts_them_to_trunk() {
    let reg = registry().expect("verbs.toml");
    let agent = authority(LaunchProfile::Agent, &["read", "post"]);
    let preparer = authority(LaunchProfile::Preparer, &["read", "post"]);
    let parse = |argv: &[&str]| {
        let argv: Vec<String> = argv.iter().map(|a| (*a).to_string()).collect();
        fa_cli::args::parse(&argv, &reg.value_flags(), &reg.switches()).expect("parses")
    };
    for verb in ["invoice", "bill", "receipt", "payment"] {
        let trunk = parse(&[verb, "--party", "C-17", "--number", "1"]);
        let refused = fa_cli::cli::bound_command_admissible(reg, verb, &trunk, &agent)
            .expect_err("an Agent never posts a typed document to trunk");
        assert!(refused.contains("FA-REF-013"), "{verb}: {refused}");
        assert!(
            fa_cli::cli::bound_command_admissible(reg, verb, &trunk, &preparer).is_ok(),
            "{verb}: a Preparer launch posts to trunk"
        );
        for planning in [
            &["--dry-run"][..],
            &["--draft", "close-03"][..],
            &["--scenario", "but-for"][..],
        ] {
            let mut argv = vec![verb, "--party", "C-17", "--number", "1"];
            argv.extend_from_slice(planning);
            assert!(
                fa_cli::cli::bound_command_admissible(reg, verb, &parse(&argv), &agent).is_ok(),
                "{verb} {planning:?}: an Agent may rehearse, draft or run in a scenario"
            );
        }
    }
    // A reclassification moves an amount on trunk too (fa-i7e): refused the
    // same way before anything is read, and rehearsable the same way.
    let reclass = [
        "reclass",
        "E:00000000000000000000000000000001",
        "--from",
        "6100",
        "--to",
        "6200",
        "--amount",
        "1.00 USD",
        "--reason",
        "WrongAccount",
    ];
    let refused = fa_cli::cli::bound_command_admissible(reg, "reclass", &parse(&reclass), &agent)
        .expect_err("an Agent never reclassifies on trunk");
    assert!(refused.contains("FA-REF-013"), "reclass: {refused}");
    assert!(
        fa_cli::cli::bound_command_admissible(reg, "reclass", &parse(&reclass), &preparer).is_ok(),
        "reclass: a Preparer launch posts to trunk"
    );
    for planning in [&["--dry-run"][..], &["--draft", "close-03"][..]] {
        let mut argv = reclass.to_vec();
        argv.extend_from_slice(planning);
        assert!(
            fa_cli::cli::bound_command_admissible(reg, "reclass", &parse(&argv), &agent).is_ok(),
            "reclass {planning:?}: an Agent may rehearse or draft a reclassification"
        );
    }
}

/// A bank-detail change is the business-email-compromise vector (plan
/// §14.4): no launch-bound session changes a party's identifiers, whatever
/// it holds. No launch ceiling includes schema_change today, so the other
/// REA changes are refused by the op check; identifiers has no launch
/// mapping at all, so a wider future ceiling cannot reach it.
#[test]
fn no_launch_session_changes_a_partys_bank_details() {
    let ceiling: Vec<&str> = LaunchProfile::Preparer
        .ceiling()
        .iter()
        .map(|op| op.name())
        .collect();
    let holder = authority(LaunchProfile::Preparer, &ceiling);
    refused_before_open(
        &holder,
        &[
            "party",
            "identifiers",
            "V-17",
            "--identifier",
            "bank_account=000123",
            "--key",
            "chg-1",
            "--json",
        ],
        "FA-REF-011",
    );
    let reg = registry().expect("verbs.toml");
    let parse = |argv: &[&str]| {
        let argv: Vec<String> = argv.iter().map(|a| (*a).to_string()).collect();
        fa_cli::args::parse(&argv, &reg.value_flags(), &reg.switches()).expect("parses")
    };
    let identifiers = parse(&[
        "party",
        "identifiers",
        "V-17",
        "--identifier",
        "bank_account=000123",
        "--key",
        "chg-1",
    ]);
    assert_eq!(
        fa_cli::cli::bound_command_ops("party", &identifiers),
        None,
        "no grant reaches a bank-detail change"
    );
    assert_eq!(
        fa_cli::cli::bound_command_ops(
            "party",
            &parse(&["party", "bind", "V-17", "--external-id", "qbo:55"])
        ),
        Some(&[fa_policy::Op::SchemaChange][..]),
        "binding another system's id stays a schema_change"
    );
}

#[test]
fn owner_mutations_are_refused_before_input_files_or_book_creation() {
    let authority = authority(LaunchProfile::Preparer, &[]);
    for argv in [
        vec!["book", "create", "--name", "Forged book", "--json"],
        vec!["chart", "import", "unread-chart.json", "--json"],
        vec!["period", "create", "--fiscal-year", "2026", "--json"],
        vec!["period", "open", "FY2026-P03", "--json"],
        vec!["period", "soft-close", "FY2026-P03", "--json"],
        vec![
            "document",
            "add",
            "unread-evidence.pdf",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    ] {
        refused_before_open(&authority, &argv, "FA-REF-011");
    }
    // Creating periods has no plan-only form: the flag is refused, never
    // taken as a promise to write nothing.
    let (exit, out) = run(
        &authority,
        &[
            "period",
            "create",
            "--fiscal-year",
            "2026",
            "--plan-out",
            "true",
            "--json",
        ],
    );
    assert_eq!(exit, 2, "{out:?}");
    assert!(
        out.stdout
            .contains("--plan-out is not a flag of `fa period create`"),
        "{out:?}"
    );
    assert!(!authority.book().exists());
}

#[test]
fn handlers_cannot_add_operations_omitted_from_the_launch_grant() {
    let reader = authority(LaunchProfile::Preparer, &["read"]);
    for argv in [
        vec!["post", "--intent", "-", "--json"],
        vec!["reserve", "--intent", "-", "--json"],
        vec!["resolve", "--intent", "-", "--json"],
        vec![
            "reverse",
            "not-yet-parsed",
            "--reason",
            "WrongAccount",
            "--json",
        ],
        vec!["approve", "--proposal", "not-yet-parsed", "--json"],
        vec!["checkpoint", "create", "--json"],
        vec!["verify", "book", "--json"],
        vec!["verify", "registers", "--period", "FY2026-P03", "--json"],
        vec!["verify", "periods", "--json"],
        vec!["verify", "approvals", "--json"],
        vec!["verify", "replay", "--json"],
        vec!["registers", "advance", "--period", "FY2026-P03", "--json"],
        vec![
            "registers",
            "materialize",
            "--period",
            "FY2026-P03",
            "--json",
        ],
    ] {
        refused_before_open(&reader, &argv, "FA-REF-011");
    }
    let verifier = authority(LaunchProfile::Agent, &["verify"]);
    for argv in [
        vec!["book", "open", "--json"],
        vec!["book", "info", "--json"],
        vec!["chart", "list", "--json"],
        vec!["period", "list", "--json"],
        vec!["tb", "--period", "FY2026-P03", "--json"],
        vec!["verify", "book", "--json"],
        vec!["verify", "registers", "--period", "FY2026-P03", "--json"],
        vec!["verify", "periods", "--json"],
        vec!["verify", "approvals", "--json"],
        vec!["verify", "replay", "--json"],
    ] {
        refused_before_open(&verifier, &argv, "FA-REF-011");
    }
}

#[test]
fn report_certification_requires_produce_before_any_book_or_output_observation() {
    let reader = authority(LaunchProfile::Agent, &["read"]);
    for argv in [
        vec!["tb", "--period", "FY2026-P03", "--certify", "--json"],
        vec![
            "tb",
            "--period",
            "FY2026-P03",
            "--dimension",
            "cost_center=not-created",
            "--certificate-out",
            "unwritten.cert",
            "--json",
        ],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--certify",
            "--json",
        ],
        vec![
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certificate-out",
            "unwritten.cert",
            "--json",
        ],
        vec![
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--certify",
            "--json",
        ],
        vec![
            "open-items",
            "--account",
            "1200",
            "--certificate-out",
            "unwritten.cert",
            "--json",
        ],
        vec![
            "tb",
            "--summary",
            "--period",
            "FY2026-P03",
            "--certify",
            "--json",
        ],
        vec![
            "tb",
            "--summary",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            "unwritten.cert",
            "--json",
        ],
        vec![
            "gl",
            "roll-forward",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--certify",
            "--json",
        ],
        vec![
            "gl",
            "aging",
            "--as-of",
            "2026-03-31",
            "--certify",
            "--json",
        ],
    ] {
        refused_before_open(&reader, &argv, "FA-REF-011");
    }
}

#[test]
fn revoked_report_and_evidence_authority_cannot_disclose_book_or_instant_metadata() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::{Id128, principal_vid};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
    use fa_time::{DateDay, FiscalCalendar};

    // Real retained ticks bracket an earlier report coordinate. The same
    // holder-bound token is first issued, admitted, and then revoked at HEAD.
    const LOWER_NS: u64 = 1_773_576_000_000_000_000;
    const UPPER_NS: u64 = 1_773_576_010_000_000_000;
    const INSTANT: &str = "2026-03-15T12:00:05Z";
    const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let dir = fixture();
    let book_dir = dir.join("held-book");
    // File containment is admitted before the book. An existing in-root
    // malformed artifact lets these cases reach the current native read check.
    std::fs::write(dir.join("supplied.cert"), b"not a certificate").unwrap();
    // A well-formed intent, so a scenario run reaches the authority check.
    std::fs::write(
        dir.join("scenario-intent.json"),
        br#"{"effective_date":"2026-03-15","idempotency_key":"what-if","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"4000","amount":"1.00 USD"}]}"#,
    )
    .unwrap();
    // A well-formed explicit allocation: without admission before the book
    // opens, its basis document would be written before the kernel refused.
    std::fs::write(
        dir.join("allocation-intent.json"),
        br#"{"source":"6000","source_side":"credit","total":"1.00 USD","effective_date":"2026-03-15","idempotency_key":"alloc-revoked","method":"largest_remainder","targets":[{"account":"1000","weight":1}]}"#,
    )
    .unwrap();
    let day = DateDay::parse("2026-03-15").unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x3a),
        BookSpec {
            book_id: Id128([0x3b; 16]),
            name: "Current report authority".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("report-authority", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(58),
    )
    .unwrap();
    let schema = Capability::embedded(principal_vid("report-issuer"), &["schema_change"]).unwrap();
    book.create_periods(2026, schema.holder(), &schema)
        .unwrap()
        .unwrap();
    let issuer = Capability::embedded(
        principal_vid("report-issuer"),
        &[
            "issue_capability",
            "read",
            "verify",
            "produce",
            "post",
            "reconcile",
            "maintain",
        ],
    )
    .unwrap();
    let secret = [0x39; 32];
    let issued = Capability::new(
        principal_vid("report-preparer"),
        Profile::Human,
        &[
            Op::Read,
            Op::Verify,
            Op::Produce,
            Op::Post,
            Op::Reconcile,
            Op::Maintain,
        ],
        issuer.holder(),
    )
    .unwrap()
    .holder_bound(possession_digest(&secret));
    book.issue_capability(
        issuer.clone(),
        issued.clone(),
        day,
        b"issue-report-preparer",
        "Read and retain reports and evidence",
    )
    .unwrap()
    .unwrap();
    let token = CapabilityToken::new("report-preparer", issued.clone(), secret).unwrap();
    let authority = LaunchAuthority::from_token(book_dir.clone(), None, &token)
        .unwrap()
        .with_files(Some(dir.clone()))
        .unwrap();
    let runtime = RuntimeBuilder::new().build().unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(issuer.holder(), &["witness"]).unwrap();
    let lower = runtime
        .block_on(book.record_tick(&cx, LOWER_NS, true, &witness))
        .unwrap()
        .unwrap();
    let upper = runtime
        .block_on(book.record_tick(&cx, UPPER_NS, true, &witness))
        .unwrap()
        .unwrap();
    let held = |book: &mut Book, argv: &[&str]| {
        let argv: Vec<String> = argv.iter().map(|arg| (*arg).to_string()).collect();
        run_with_authority(
            &argv,
            Books::Held {
                book,
                dir: book_dir.clone(),
            },
            Files {
                cwd: None,
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        )
    };

    // An admitted caller gets the explicit unsupported-format refusal and
    // real resolution evidence. After revocation even that evidence is hidden.
    let before = book_head(&book);
    let (exit, allowed) = held(
        &mut book,
        &[
            "tb",
            "--summary",
            "--as-of",
            "2026-03-31",
            "--as-known-at",
            INSTANT,
            "--certify",
            "--json",
        ],
    );
    assert_eq!(exit, 2, "{allowed:?}");
    let allowed = event(&authority, &allowed);
    let coordinate = allowed.get("coordinate").unwrap();
    assert_eq!(
        coordinate.get("known_at"),
        Some(&Json::Int(i128::from(lower.recorded_at.0))),
        "{allowed:?}",
    );
    let time = coordinate.get("time_evidence").unwrap();
    for (name, tick) in [("lower", &lower), ("upper", &upper)] {
        assert_eq!(
            time.get(name).and_then(|tick| tick.get("recorded_at")),
            Some(&Json::Int(i128::from(tick.recorded_at.0))),
        );
    }
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let access = book.access_log(&read_cap, before).unwrap().unwrap();
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].record.command, "tb");
    assert_eq!(access[0].record.principal_name, "report-preparer");
    assert_eq!(access[0].observed_at, before);
    assert_eq!(access[0].recorded_at.0, before.0 + 1);
    assert_eq!(book_head(&book), access[0].recorded_at);

    // With live authority the same contained file reaches certificate
    // decoding; after revocation its malformed contents must remain unread.
    for argv in [
        vec!["replay", "supplied.cert", "--json"],
        vec!["certificate", "status", "supplied.cert", "--json"],
    ] {
        let before_attempt = book_head(&book);
        let (exit, allowed) = held(&mut book, &argv);
        assert_eq!(exit, 8, "argv={argv:?}\n{allowed:?}");
        let allowed = event(&authority, &allowed);
        assert_ne!(allowed.get("book"), Some(&Json::Null));
        assert_eq!(
            allowed
                .get("data")
                .and_then(|data| data.get("refusal_id"))
                .and_then(Json::as_str),
            Some("FA-REF-150"),
        );
        let access = book.access_log(&read_cap, before_attempt).unwrap().unwrap();
        assert_eq!(
            access.len(),
            1,
            "an admitted attempt is audited before decoding"
        );
        assert_eq!(access[0].record.principal_name, "report-preparer");
        assert_eq!(access[0].observed_at, before_attempt);
        assert_eq!(access[0].recorded_at.0, before_attempt.0 + 1);
        assert_eq!(book_head(&book), access[0].recorded_at);
    }

    book.revoke_capability(
        issuer,
        issued.commitment().unwrap(),
        day,
        b"revoke-report-preparer",
        "Withdraw report and evidence access",
    )
    .unwrap()
    .unwrap();
    let revoked_head = book_head(&book);
    let historical = lower.recorded_at.0.to_string();
    let mut commands = Vec::new();
    for mode in [
        vec![],
        vec!["--certify"],
        vec!["--certificate-out", "unwritten.cert"],
    ] {
        for selector in [
            vec!["--as-of", "2026-03-31", "--as-known-at", INSTANT],
            vec![
                "--as-of",
                "2026-03-31",
                "--as-known-at",
                historical.as_str(),
            ],
            vec!["--fiscal-year", "2099"],
            vec!["--period", "NEVER_REPORTED", "--as-originally-reported"],
        ] {
            let mut command = vec!["tb", "--summary"];
            command.extend(selector);
            command.extend(mode.iter().copied());
            commands.push(command);
        }
        for sub in ["detail", "roll-forward", "aging", "cash-flow"] {
            let mut command = vec!["gl", sub, "--account", "1000", "--as-known-at", INSTANT];
            if sub == "aging" {
                command.extend(["--as-of", "2026-03-31"]);
            } else {
                command.extend(["--from", "2026-03-01", "--to", "2026-03-31"]);
            }
            if sub == "cash-flow" {
                command.extend(["--policy", "-"]);
            }
            command.extend(mode.iter().copied());
            if sub == "aging" {
                let mut reconciliation = command.clone();
                reconciliation.push("--reconcile");
                commands.push(reconciliation);
            }
            commands.push(command);
        }
    }
    commands.extend([
        vec!["gl", "lots", "--account", "1000", "--as-known-at", INSTANT],
        vec!["replay", "supplied.cert", "--expect", "{"],
        vec![
            "bank",
            "match",
            "--import",
            ZERO_DIGEST,
            "--as-known-at",
            INSTANT,
        ],
        vec![
            "bank",
            "import",
            "-",
            "--bank-format",
            "camt053",
            "--account",
            "1000",
        ],
        vec!["finding", "list", "--certificate", ZERO_DIGEST],
        vec!["finding", "runs", "--cursor", "invalid"],
        vec!["finding", "export", "--certificate", ZERO_DIGEST],
        vec!["finding", "replay", "-"],
        vec![
            "scenario",
            "run",
            "nope",
            "--intent",
            "scenario-intent.json",
        ],
        vec![
            "post",
            "--intent",
            "scenario-intent.json",
            "--scenario",
            "nope",
        ],
        vec!["allocate", "--intent", "allocation-intent.json"],
        vec!["registers", "advance", "--period", "FY2026-P03"],
        vec!["registers", "materialize", "--period", "FY2026-P03"],
        vec!["verify", "registers", "--period", "FY2026-P03"],
        vec!["verify", "book"],
        vec!["verify", "replay"],
        // Handlers that open the book without their own admission: the
        // bound session's token is admitted as current at the open itself.
        vec!["tb", "--period", "FY2026-P03"],
        vec!["entry", "show", "00000000000000000000000000000001"],
        vec!["explain", "period", "FY2026-P03"],
        vec!["triage"],
        vec!["verify", "accumulator"],
        vec!["verify", "projections"],
        vec!["scenario", "list"],
        vec!["scenario", "show", "nope"],
        vec!["scenario", "diff", "nope", "--period", "FY2026-P03"],
        vec!["party", "list"],
        vec!["instrument", "list"],
        vec!["entity", "list"],
        vec!["document", "list"],
        vec!["document", "list", "--kind", "BankStatement"],
        vec!["verify", "periods", "--as-known-at", INSTANT],
        vec!["verify", "periods", "--as-known-at", historical.as_str()],
        vec!["verify", "approvals", "--as-known-at", INSTANT],
        vec!["verify", "approvals", "--as-known-at", historical.as_str()],
        vec!["replay", "-"],
        vec!["replay", ZERO_DIGEST],
        vec!["replay", "supplied.cert", "--output", "unwritten.cert"],
        vec!["certificate", "status", "-"],
        vec!["certificate", "status", ZERO_DIGEST],
        vec!["certificate", "status", "supplied.cert"],
    ]);
    for mut argv in commands {
        argv.push("--json");
        let (exit, denied) = held(&mut book, &argv);
        assert_eq!(exit, 7, "argv={argv:?}\n{denied:?}");
        let denied = event(&authority, &denied);
        assert_eq!(denied.get("event").and_then(Json::as_str), Some("error"));
        assert_eq!(denied.get("book"), Some(&Json::Null), "argv={argv:?}");
        assert_eq!(denied.get("coordinate"), Some(&Json::Null), "argv={argv:?}");
        assert_eq!(
            denied
                .get("data")
                .and_then(|data| data.get("refusal_id"))
                .and_then(Json::as_str),
            Some("FA-REF-023"),
            "argv={argv:?}\n{denied:?}",
        );
        assert_eq!(book_head(&book), revoked_head);
        assert!(!dir.join("unwritten.cert").exists());
    }
}

#[test]
fn plan_files_and_plan_output_flags_cannot_confirm_a_dangerous_commit() {
    let authority = authority(LaunchProfile::Preparer, &[]);
    for transition in ["close", "lock", "reopen"] {
        for extra in [
            vec![],
            vec!["--plan", "false"],
            vec!["--plan-out", "true", "--plan", "false"],
            vec!["--plan-out=true", "--plan=false"],
            vec!["--plan-out", "true", "--approval", ""],
        ] {
            let mut argv = vec!["period", transition, "FY2026-P03"];
            argv.extend(extra);
            argv.push("--json");
            refused_before_open(&authority, &argv, "FA-REF-007");
        }
    }
}

#[test]
fn only_an_actual_read_authorized_inline_period_plan_can_reach_the_book() {
    let reader = authority(LaunchProfile::Agent, &["read"]);
    let plan = reader
        .book()
        .parent()
        .expect("fixture parent")
        .join("review.plan");
    let argv = [
        "period",
        "lock",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--dry-run",
        "--json",
    ];
    let (exit, out) = run(&reader, &argv);
    assert_eq!(
        exit, 4,
        "a permitted plan reaches the missing book: {out:?}"
    );
    let event = event(&reader, &out);
    assert_eq!(
        event.get("data").and_then(|data| data.get("refusal_id")),
        Some(&Json::Null),
        "the failure is opening the fixture, not fabricated commit authority: {out:?}"
    );
    assert!(!plan.exists(), "no plan may be fabricated without a book");
    let poster = authority(LaunchProfile::Preparer, &["post"]);
    refused_before_open(&poster, &argv, "FA-REF-011");
}

#[test]
fn bound_handlers_refuse_file_paths_before_observing_the_book() {
    let authority = authority(
        LaunchProfile::Preparer,
        &["read", "post", "verify", "produce", "reconcile"],
    );
    let target = authority.book().parent().unwrap().join("preserve.txt");
    std::fs::write(&target, "preserve this host file").unwrap();
    let path = target.to_str().unwrap();
    for argv in [
        vec![
            "period",
            "close",
            "FY2026-P03",
            "--plan-out",
            path,
            "--json",
        ],
        vec!["post", "--intent", path, "--dry-run", "--json"],
        vec![
            "reverse",
            "00000000000000000000000000000001",
            "--reason",
            "WrongAmount",
            "--replace-with",
            path,
            "--json",
        ],
        vec!["commit", "--plan", path, "--json"],
        vec!["replay", path, "--json"],
        vec!["certificate", "status", path, "--json"],
        vec!["import", "qbo", path, "--account", "1000", "--json"],
        vec!["import", "ofx", path, "--account", "1000", "--json"],
        vec!["import", "bai2", path, "--account", "1000", "--json"],
        vec![
            "import",
            "camt",
            path,
            "--bank-format",
            "camt052",
            "--account",
            "1000",
            "--json",
        ],
        vec!["tb", "--certificate-out", path, "--json"],
        vec!["subledger", "detail", "--input", path, "--json"],
        vec![
            "subledger",
            "feed",
            "--input",
            path,
            "--key",
            "feed-group",
            "--scenario",
            "forecast",
            "--json",
        ],
        vec!["subledger", "manifest", "--input", path, "--json"],
    ] {
        for leased in [false, true] {
            let books = if leased {
                Books::LeasedOnOpen {
                    lease: registry().unwrap().daemon.lease.clone(),
                    note: "forbidden path must not acquire a lease".to_string(),
                    held: None,
                }
            } else {
                Books::Dir
            };
            let args: Vec<String> = argv.iter().map(|value| (*value).to_string()).collect();
            let (exit, out) = run_with_authority(
                &args,
                books,
                Files {
                    cwd: None,
                    stdin: Stdin::Missing,
                },
                &authority,
                true,
            );
            assert_eq!(exit, 2, "leased={leased}, argv={argv:?}\n{out:?}");
            let event = event(&authority, &out);
            assert_eq!(event.get("book"), Some(&Json::Null));
            assert_eq!(event.get("coordinate"), Some(&Json::Null));
            assert!(
                event
                    .get("data")
                    .and_then(|data| data.get("message"))
                    .and_then(Json::as_str)
                    .unwrap()
                    .contains("filesystem")
            );
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                "preserve this host file"
            );
            assert!(!authority.book().exists());
        }
    }
}

#[test]
fn external_subledger_inputs_respect_launch_and_daemon_files_roots() {
    use fa::{Book, BookKeys, Entropy};
    use fa_cli::cli::preflight_for_daemon;
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;

    let dir = fixture();
    let book_dir = dir.join("held-subledger-book");
    let allowed = dir.join("allowed");
    std::fs::create_dir(&allowed).unwrap();
    let allowed = fa_cli::authority::validate_files_root(allowed).unwrap();
    // Admission must not parse either file, even for a permitted path.
    const CONTENT: &[u8] = b"external source contents are not preflight input";
    std::fs::write(allowed.join("inside.json"), CONTENT).unwrap();
    let outside = dir.join("outside.json");
    std::fs::write(&outside, CONTENT).unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x7b),
        BookSpec {
            book_id: Id128([0x7b; 16]),
            name: "External source containment".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("external-source-paths", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(123),
    )
    .unwrap();
    let no_files = LaunchAuthority::new(
        book_dir.clone(),
        None,
        "feed-agent",
        LaunchProfile::Agent,
        &["read", "post"],
    )
    .unwrap();
    let authority = no_files.clone().with_files(Some(allowed.clone())).unwrap();
    let before = book_head(&book);
    for operation in ["detail", "feed", "manifest"] {
        let argv = |path: &str| {
            let mut args = vec!["subledger", operation, "--input", path, "--json"];
            if operation == "feed" {
                args.extend(["--key", "feed-group", "--scenario", "forecast"]);
            }
            args.into_iter().map(str::to_string).collect::<Vec<_>>()
        };
        for session in [Some(&authority), None] {
            assert!(
                preflight_for_daemon(
                    &argv("inside.json"),
                    &mut book,
                    book_dir.clone(),
                    Some(allowed.clone()),
                    None,
                    session,
                )
                .is_ok(),
                "{operation}: an in-root source is admissible without parsing it"
            );
            for path in ["../outside.json", outside.to_str().unwrap()] {
                let (exit, out) = preflight_for_daemon(
                    &argv(path),
                    &mut book,
                    book_dir.clone(),
                    Some(allowed.clone()),
                    None,
                    session,
                )
                .expect_err("external source input must remain inside its files root");
                assert_eq!(exit, 2, "{operation}: {out:?}");
                let response = json::parse(out.stdout.lines().next().unwrap()).unwrap();
                assert_eq!(response.get("book"), Some(&Json::Null), "{out:?}");
                assert_eq!(response.get("coordinate"), Some(&Json::Null), "{out:?}");
                let message = response
                    .get("data")
                    .and_then(|data| data.get("message"))
                    .and_then(Json::as_str)
                    .unwrap();
                assert!(message.contains("--input"), "{out:?}");
                assert!(
                    message.contains(if session.is_some() {
                        "outside the launch --files root"
                    } else {
                        "outside the daemon --files-root"
                    }),
                    "{out:?}"
                );
            }
        }
        assert!(
            preflight_for_daemon(
                &argv("-"),
                &mut book,
                book_dir.clone(),
                None,
                None,
                Some(&no_files),
            )
            .is_ok(),
            "{operation}: inline sources require no host filesystem grant"
        );
    }
    assert_eq!(book_head(&book), before, "preflight publishes nothing");
    assert_eq!(std::fs::read(&outside).unwrap(), CONTENT);
    assert_eq!(std::fs::read(allowed.join("inside.json")).unwrap(), CONTENT);
}

/// Six arguments that named a host file outside the root and were opened
/// anyway (fa-8ng9).
#[test]
fn report_package_and_reference_files_stay_inside_both_files_roots() {
    use fa::{Book, BookKeys, Entropy};
    use fa_cli::cli::preflight_for_daemon;
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;

    const PACKAGE: [&str; 10] = [
        "bundle",
        "produce",
        "--scope",
        "scenario:next-year",
        "--redaction",
        "privileged-v2",
        "--claim",
        "conditional-arithmetic",
        "--period",
        "FY2026-P03",
    ];
    // What the refusal names, the command up to its path, and whether an
    // agent's launch ceiling admits the command at all.
    let commands: [(&str, Vec<&str>, bool); 6] = [
        (
            "--certificate",
            vec!["bundle", "produce", "--certificate"],
            true,
        ),
        (
            "--expect-request",
            [&PACKAGE[..], &["--expect-request"]].concat(),
            true,
        ),
        (
            "--privilege-manifest-out",
            [&PACKAGE[..], &["--privilege-manifest-out"]].concat(),
            true,
        ),
        ("file", vec!["document", "add-by-reference"], true),
        ("file", vec!["instrument", "profile"], false),
        (
            "--report",
            vec!["export", "warehouse", "--connector", "fwc", "--report"],
            false,
        ),
    ];
    let argv = |command: &[&str], path: &str| -> Vec<String> {
        command
            .iter()
            .chain(&[path, "--json"])
            .map(|word| (*word).to_string())
            .collect()
    };
    let refused = |(status, out): (u8, Captured), argument: &str, reason: &str| {
        assert_eq!(status, 2, "{argument}: {out:?}");
        let event = json::parse(out.stdout.lines().next().unwrap()).unwrap();
        assert_eq!(event.get("book"), Some(&Json::Null), "{out:?}");
        assert_eq!(event.get("coordinate"), Some(&Json::Null), "{out:?}");
        let message = event
            .get("data")
            .and_then(|data| data.get("message"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(message.starts_with(argument), "{out:?}");
        assert!(message.contains(reason), "{out:?}");
    };

    let dir = fixture();
    let book_dir = dir.join("held-report-book");
    let allowed = dir.join("allowed");
    std::fs::create_dir(&allowed).unwrap();
    let allowed = fa_cli::authority::validate_files_root(allowed).unwrap();
    // A command that read this would answer with a word out of it.
    const CONTENT: &[u8] = b"{\"secret\": \"unread\"}";
    std::fs::write(allowed.join("inside.json"), CONTENT).unwrap();
    let outside = dir.join("outside.json");
    std::fs::write(&outside, CONTENT).unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x7c),
        BookSpec {
            book_id: Id128([0x7c; 16]),
            name: "Report file containment".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("report-file-paths", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(124),
    )
    .unwrap();
    let no_files = LaunchAuthority::new(
        book_dir.clone(),
        None,
        "report-agent",
        LaunchProfile::Agent,
        &["read", "post", "produce"],
    )
    .unwrap();
    let authority = no_files.clone().with_files(Some(allowed.clone())).unwrap();
    let before = book_head(&book);

    for (argument, command, bound) in &commands {
        let output = argument.ends_with("-out");
        let inside = if output { "new.json" } else { "inside.json" };
        let sessions = [bound.then_some(&authority), None];
        if *bound {
            refused(
                run(
                    &no_files,
                    &[command.as_slice(), &[inside, "--json"]].concat(),
                ),
                argument,
                "host filesystem path",
            );
            assert!(!book_dir.exists(), "no book is opened for a refused path");
        }
        // The last round is the daemon's own caller, who holds no token.
        for session in sessions.iter().skip(usize::from(!*bound)) {
            let permitted = preflight_for_daemon(
                &argv(command, inside),
                &mut book,
                book_dir.clone(),
                Some(allowed.clone()),
                None,
                *session,
            );
            assert!(permitted.is_ok(), "{argument}: {permitted:?}");
            for path in ["../outside.json", outside.to_str().unwrap()] {
                refused(
                    preflight_for_daemon(
                        &argv(command, path),
                        &mut book,
                        book_dir.clone(),
                        Some(allowed.clone()),
                        None,
                        *session,
                    )
                    .expect_err("a path outside the root is refused"),
                    argument,
                    if session.is_some() {
                        "outside the launch --files root"
                    } else {
                        "outside the daemon --files-root"
                    },
                );
            }
        }
        refused(
            preflight_for_daemon(
                &argv(command, inside),
                &mut book,
                book_dir.clone(),
                None,
                None,
                None,
            )
            .expect_err("a daemon without a files root opens no file"),
            argument,
            "without --files-root",
        );
        // Stdin and a report the book keeps are not host paths.
        let retained = format!("C:{}", "1".repeat(64));
        let mut inline = Vec::new();
        if !output {
            inline.push("-");
        }
        if matches!(*argument, "--certificate" | "--report") {
            inline.push(&retained);
        }
        for value in inline {
            let permitted = preflight_for_daemon(
                &argv(command, value),
                &mut book,
                book_dir.clone(),
                None,
                None,
                None,
            );
            assert!(permitted.is_ok(), "{argument} {value}: {permitted:?}");
        }
    }
    assert_eq!(book_head(&book), before, "preflight publishes nothing");
    assert_eq!(std::fs::read(&outside).unwrap(), CONTENT);
    assert!(!allowed.join("new.json").exists());
}

/// `--fmd-bin` names the program that renders. A session that may only read,
/// or any client of fad, could start whatever the host has (fa-6rbf). It is
/// refused inside the files root too: the session may write there.
#[test]
fn a_confined_session_and_a_daemon_request_cannot_choose_the_program_that_renders() {
    use fa::{Book, BookKeys, Entropy};
    use fa_cli::cli::preflight_for_daemon;
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;

    const RENDER: [&str; 8] = [
        "tb",
        "--period",
        "FY2026-P03",
        "--render",
        "html",
        "--out",
        "report.html",
        "--json",
    ];
    let argv = |program: Option<&str>| -> Vec<String> {
        let chosen = program.map(|program| format!("--fmd-bin={program}"));
        RENDER
            .iter()
            .map(|word| (*word).to_string())
            .chain(chosen)
            .collect()
    };
    let refused = |(status, out): (u8, Captured), case: &str| {
        assert_eq!(status, 2, "{case}: {out:?}");
        let event = json::parse(out.stdout.lines().next().unwrap()).unwrap();
        assert_eq!(event.get("book"), Some(&Json::Null), "{case}: {out:?}");
        let message = event
            .get("data")
            .and_then(|data| data.get("message"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(
            message.starts_with("--fmd-bin names a program"),
            "{case}: {out:?}"
        );
    };

    let dir = fixture();
    let book_dir = dir.join("held-render-book");
    let allowed = dir.join("allowed");
    std::fs::create_dir(&allowed).unwrap();
    let allowed = fa_cli::authority::validate_files_root(allowed).unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x6b),
        BookSpec {
            book_id: Id128([0x6b; 16]),
            name: "Renderer choice".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("renderer-choice", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(107),
    )
    .unwrap();
    let unrooted = LaunchAuthority::new(
        book_dir.clone(),
        None,
        "render-agent",
        LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let rooted = unrooted.clone().with_files(Some(allowed.clone())).unwrap();
    let before = book_head(&book);

    let outside = dir.join("planted");
    for program in [
        outside.to_str().unwrap(),
        "../planted",
        "inside-the-root",
        "fmd",
    ] {
        let words = argv(Some(program));
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        for (route, session) in [("no files root", &unrooted), ("files root", &rooted)] {
            refused(run(session, &words), &format!("token, {route}: {program}"));
        }
        for (route, root, session) in [
            ("owner over fad", Some(&allowed), None),
            ("owner over fad, no files root", None, None),
            ("session over fad", Some(&allowed), Some(&rooted)),
        ] {
            refused(
                preflight_for_daemon(
                    &argv(Some(program)),
                    &mut book,
                    book_dir.clone(),
                    root.cloned(),
                    None,
                    session,
                )
                .expect_err("a chosen program is refused before any handler"),
                &format!("{route}: {program}"),
            );
        }
    }
    assert!(
        !book_dir.exists(),
        "no book is opened for a refused program"
    );
    // The same report without a program of the caller's own is admitted.
    for session in [None, Some(&rooted)] {
        let permitted = preflight_for_daemon(
            &argv(None),
            &mut book,
            book_dir.clone(),
            Some(allowed.clone()),
            None,
            session,
        );
        assert!(permitted.is_ok(), "{permitted:?}");
    }
    assert_eq!(book_head(&book), before, "preflight publishes nothing");
}

#[test]
fn case_equity_request_paths_respect_launch_and_daemon_files_roots() {
    use fa::{Book, BookKeys, Entropy};
    use fa_cli::cli::preflight_for_daemon;
    use fa_journal::BookSpec;
    use fa_model::{Id128, principal_vid};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
    use fa_time::{DateDay, FiscalCalendar};

    fn argv(flag: &str, path: &str) -> Vec<String> {
        const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut words = if flag == "--equity-request" {
            vec![
                "case",
                "disclose",
                "1",
                "--document",
                DIGEST,
                "--certificate",
                DIGEST,
                "--equity-certificate",
                DIGEST,
            ]
        } else {
            vec![
                "case",
                "diff",
                "1",
                "--equity",
                "--period",
                "FY2026-P03",
                "--unit",
                "USD",
            ]
        };
        words.extend([flag, path, "--json"]);
        words.into_iter().map(str::to_string).collect()
    }

    fn refused((status, out): (u8, Captured), flag: &str, message: &str) {
        assert_eq!(status, 2, "{flag}: {out:?}");
        let lines: Vec<_> = out.stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{out:?}");
        registry().unwrap().check_line(lines[0]).unwrap();
        let event = json::parse(lines[0]).unwrap();
        assert_eq!(event.get("event").and_then(Json::as_str), Some("error"));
        assert_eq!(event.get("book"), Some(&Json::Null), "{out:?}");
        assert_eq!(event.get("coordinate"), Some(&Json::Null), "{out:?}");
        let actual = event
            .get("data")
            .and_then(|data| data.get("message"))
            .and_then(Json::as_str)
            .unwrap();
        assert!(actual.contains(flag), "{out:?}");
        assert!(actual.contains(message), "{out:?}");
    }

    let dir = fixture();
    let book_dir = dir.join("held-equity-book");
    let allowed = dir.join("allowed");
    std::fs::create_dir(&allowed).unwrap();
    let allowed = fa_cli::authority::validate_files_root(allowed).unwrap();
    // Containment preflight must not parse request content or create output.
    // The complete case lifecycle is exercised separately by the case tests.
    const CONTENT: &[u8] = b"request contents must remain unread during path admission";
    std::fs::write(allowed.join("inside.request"), CONTENT).unwrap();
    let outside = dir.join("outside.request");
    std::fs::write(&outside, CONTENT).unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x79),
        BookSpec {
            book_id: Id128([0x79; 16]),
            name: "Case equity request containment".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("equity-paths", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(121),
    )
    .unwrap();
    let schema =
        Capability::embedded(principal_vid("equity-path-issuer"), &["schema_change"]).unwrap();
    book.create_periods(2026, schema.holder(), &schema)
        .unwrap()
        .unwrap();
    let issuer = Capability::embedded(
        principal_vid("equity-path-issuer"),
        &["issue_capability", "read", "restate"],
    )
    .unwrap();
    let secret = [0x7a; 32];
    let capability = Capability::new(
        principal_vid("equity-path-operator"),
        Profile::Human,
        &[Op::Read, Op::Restate],
        issuer.holder(),
    )
    .unwrap()
    .holder_bound(possession_digest(&secret));
    let plan = book
        .prepare_capability_issuance(
            issuer.clone(),
            capability.clone(),
            DateDay::parse("2026-03-15").unwrap(),
            b"issue-equity-path-operator",
            "Read equity comparisons and disclose their independently selected requests",
        )
        .unwrap()
        .unwrap();
    let approver_a =
        Capability::embedded(principal_vid("equity-path-approver-1"), &["approve"]).unwrap();
    let approver_b =
        Capability::embedded(principal_vid("equity-path-approver-2"), &["approve"]).unwrap();
    let a = book
        .approve_with_key(approver_a, plan.proposal_digest)
        .unwrap()
        .unwrap()
        .approval();
    let b = book
        .approve_with_key(approver_b, plan.proposal_digest)
        .unwrap()
        .unwrap()
        .approval();
    book.issue_capability_approved(issuer, &plan, vec![a, b])
        .unwrap()
        .unwrap();
    let token = CapabilityToken::new("equity-path-operator", capability, secret).unwrap();
    let no_files = LaunchAuthority::from_operator_token(book_dir.clone(), None, &token).unwrap();
    let authority = no_files.clone().with_files(Some(allowed.clone())).unwrap();
    let before = book_head(&book);

    for (flag, inside, escape) in [
        ("--equity-request", "inside.request", "../outside.request"),
        ("--request-out", "new.request", "../leaked.request"),
    ] {
        // With no launch root, even a cold book is never opened for a path
        // the caller cannot supply. The bound operator's actual rights do
        // not authorize host filesystem access.
        refused(
            run_with_authority(
                &argv(flag, inside),
                Books::Dir,
                Files {
                    cwd: None,
                    stdin: Stdin::Missing,
                },
                &no_files,
                true,
            ),
            flag,
            "host filesystem path",
        );
        assert!(!book_dir.exists());
        for session in [Some(&authority), None] {
            let permitted = preflight_for_daemon(
                &argv(flag, inside),
                &mut book,
                book_dir.clone(),
                Some(allowed.clone()),
                None,
                session,
            );
            assert!(permitted.is_ok(), "{flag}: {permitted:?}");
            for path in [escape, outside.to_str().unwrap()] {
                let rejected = preflight_for_daemon(
                    &argv(flag, path),
                    &mut book,
                    book_dir.clone(),
                    Some(allowed.clone()),
                    None,
                    session,
                )
                .expect_err("neither new request flag may escape its files root");
                refused(
                    rejected,
                    flag,
                    if session.is_some() {
                        "outside the launch --files root"
                    } else {
                        "outside the daemon --files-root"
                    },
                );
            }
        }
        refused(
            preflight_for_daemon(
                &argv(flag, inside),
                &mut book,
                book_dir.clone(),
                None,
                None,
                None,
            )
            .expect_err("a daemon without a files root admits neither path"),
            flag,
            "without --files-root",
        );
    }
    // Every repeated disclosure request is checked, not just the first.
    let mut repeated = argv("--equity-request", "inside.request");
    repeated.extend([
        "--equity-certificate".into(),
        "2222222222222222222222222222222222222222222222222222222222222222".into(),
        "--equity-request".into(),
        "../outside.request".into(),
    ]);
    refused(
        preflight_for_daemon(
            &repeated,
            &mut book,
            book_dir.clone(),
            Some(allowed.clone()),
            None,
            Some(&authority),
        )
        .expect_err("the second disclosure request is independently confined"),
        "--equity-request",
        "outside the launch --files root",
    );
    // Forwarded stdin remains available without either filesystem grant.
    assert!(
        preflight_for_daemon(
            &argv("--equity-request", "-"),
            &mut book,
            book_dir.clone(),
            None,
            None,
            Some(&no_files),
        )
        .is_ok()
    );
    assert_eq!(book_head(&book), before);
    assert_eq!(std::fs::read(&outside).unwrap(), CONTENT);
    assert_eq!(
        std::fs::read(allowed.join("inside.request")).unwrap(),
        CONTENT
    );
    assert!(!allowed.join("new.request").exists());
    assert!(!dir.join("leaked.request").exists());
    assert!(!book_dir.exists());
}

#[test]
fn positional_flag_text_and_file_cwd_cannot_rebind_the_configured_book() {
    let authority = authority(LaunchProfile::Agent, &["read"]);
    let other = fixture();
    let argv: Vec<String> = ["book", "info", "--json", "--", "--book", "another-book"]
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    let (exit, out) = run_with_authority(
        &argv,
        Books::Dir,
        Files {
            cwd: Some(other.clone()),
            stdin: Stdin::Missing,
        },
        &authority,
        true,
    );
    assert_eq!(exit, 4, "{out:?}");
    let event = event(&authority, &out);
    let message = event
        .get("data")
        .and_then(|data| data.get("message"))
        .and_then(Json::as_str)
        .expect("open failure");
    assert!(
        message.contains(&authority.book().display().to_string()),
        "{out:?}"
    );
    assert!(!message.contains(&other.display().to_string()), "{out:?}");
    assert!(!authority.book().exists());
    assert!(!other.join("another-book").exists());
}

mod source_draft_tests {
    use super::*;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::{Id128, draft_branch, principal_vid};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb_types::VId;

    const DATE: &str = "2026-03-15";

    fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
        value
            .get(key)
            .unwrap_or_else(|| panic!("missing {key}: {value:?}"))
    }

    fn text<'a>(value: &'a Json, key: &str) -> &'a str {
        field(value, key)
            .as_str()
            .unwrap_or_else(|| panic!("{key}: {value:?}"))
    }

    fn result_event(out: &Captured) -> Json {
        let lines: Vec<_> = out.stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{out:?}");
        registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap_or_else(|e| panic!("{e}: {out:?}"));
        json::parse(lines[0]).unwrap()
    }

    struct Fixture {
        book: Book,
        dir: PathBuf,
        evidence: String,
        rate: String,
    }

    impl Fixture {
        fn new() -> Self {
            Self::new_with_storage(false)
        }

        fn new_with_storage(directory: bool) -> Self {
            let dir = fixture().join("source-draft-book");
            let units = UnitRegistry::embedded().unwrap();
            let spec = BookSpec {
                book_id: Id128([0x6b; 16]),
                name: "Confined source-derived drafts".into(),
                base_unit: units.lookup("USD").unwrap(),
                calendar: FiscalCalendar::monthly("source-drafts", 1, 1).unwrap(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            };
            let keys = BookKeys::for_development(0x6a);
            let entropy = Entropy::deterministic(106);
            let book = if directory {
                Book::create_dir(&dir, keys, spec, entropy)
            } else {
                Book::create_memory(keys, spec, entropy)
            }
            .unwrap();
            let mut f = Self {
                book,
                dir,
                evidence: String::new(),
                rate: String::new(),
            };
            f.owner(&["chart", "import", "-"], Some(r#"{"accounts":[{"code":"1000","name":"USD Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"USD Payables","type":"Liability","unit":"USD"},{"code":"2100","name":"EUR Payables","type":"Liability","unit":"EUR"},{"code":"6000","name":"USD Expense","type":"Expense","unit":"USD"},{"code":"6100","name":"EUR Purchases","type":"Expense","unit":"EUR"}]}"#));
            f.owner(&["period", "create", "--fiscal-year", "2026"], None);
            f.owner(&["period", "open", "FY2026-P03"], None);
            let evidence = f.owner(
                &[
                    "document",
                    "add",
                    "-",
                    "--kind",
                    "Receipt",
                    "--grade",
                    "HumanUpload",
                ],
                Some("Independent vendor invoice for the confined draft."),
            );
            f.evidence = text(field(&evidence, "data"), "oid").into();
            let oid = f.evidence.clone();
            f.owner(
                &["attest", "review", &oid, "--as", "independent-reviewer"],
                None,
            );
            let rate = f.owner(&["fx", "rate", "add", "--from-json", "-"], Some(r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-15","retrieved_at_ns":1772712000000000000,"purpose":"spot_close","source":"independently retained quote"}"#));
            f.rate = text(field(&rate, "data"), "oid").into();
            f
        }

        fn owner(&mut self, args: &[&str], input: Option<&str>) -> Json {
            let mut argv: Vec<String> =
                vec!["--book".into(), self.dir.to_string_lossy().into_owned()];
            argv.extend(args.iter().map(|arg| (*arg).to_string()));
            argv.push("--json".into());
            let (exit, out) = fa_cli::cli::run(
                &argv,
                Books::Held {
                    book: &mut self.book,
                    dir: self.dir.clone(),
                },
                Files {
                    cwd: None,
                    stdin: input
                        .map_or(Stdin::Missing, |s| Stdin::Forwarded(s.as_bytes().to_vec())),
                },
                true,
            );
            assert_eq!(exit, 0, "owner argv={argv:?}\n{out:?}");
            result_event(&out)
        }

        /// Make and register `principal`'s signing key; its file.
        fn register_key(&mut self, principal: &str) -> String {
            let key = self.dir.with_extension(format!("{principal}.signing-key"));
            let key = key.to_str().unwrap().to_string();
            self.owner(&["principal", "key", "new", "--out", &key], None);
            self.owner(
                &[
                    "principal",
                    "key",
                    "add",
                    "--sign-key",
                    &key,
                    "--as",
                    principal,
                ],
                None,
            );
            key
        }

        fn agent(&mut self, holder: &str, draft: Option<&str>) -> (Capability, LaunchAuthority) {
            self.scoped_agent(holder, draft, |cap| cap)
        }

        fn scoped_agent(
            &mut self,
            holder: &str,
            draft: Option<&str>,
            attenuate: impl FnOnce(Capability) -> Capability,
        ) -> (Capability, LaunchAuthority) {
            let issuer =
                Capability::embedded(principal_vid("draft-issuer"), &["issue_capability", "post"])
                    .unwrap();
            let secret = [0x6c; 32];
            let mut cap = Capability::new(
                principal_vid(holder),
                Profile::Agent,
                &[Op::Post],
                issuer.holder(),
            )
            .unwrap()
            .for_books(&[self.book.context().book_id])
            .unwrap()
            .holder_bound(possession_digest(&secret));
            if let Some(name) = draft {
                cap = cap
                    .on_branch(draft_branch(self.book.context().book_id, name))
                    .unwrap();
            }
            cap = attenuate(cap);
            self.book
                .issue_capability(
                    issuer,
                    cap.clone(),
                    DateDay::parse(DATE).unwrap(),
                    format!("issue-{holder}-{}", draft.unwrap_or("unconfined")).as_bytes(),
                    "Only prepare postings within the named draft",
                )
                .unwrap()
                .unwrap();
            let token = CapabilityToken::new(holder, cap.clone(), secret).unwrap();
            let authority = LaunchAuthority::from_token(self.dir.clone(), None, &token).unwrap();
            assert!(!cap.holds(Op::Read));
            (cap, authority)
        }

        fn bound(
            &mut self,
            authority: &LaunchAuthority,
            args: &[&str],
            input: Option<&str>,
        ) -> (u8, Json) {
            let (exit, mut events) = self.bound_events(authority, args, input);
            assert_eq!(events.len(), 1, "argv={args:?}: {events:?}");
            (exit, events.remove(0))
        }

        fn bound_events(
            &mut self,
            authority: &LaunchAuthority,
            args: &[&str],
            input: Option<&str>,
        ) -> (u8, Vec<Json>) {
            let mut argv: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            argv.push("--json".into());
            let (exit, out) = run_with_authority(
                &argv,
                Books::Held {
                    book: &mut self.book,
                    dir: self.dir.clone(),
                },
                Files {
                    cwd: None,
                    stdin: input
                        .map_or(Stdin::Missing, |s| Stdin::Forwarded(s.as_bytes().to_vec())),
                },
                authority,
                true,
            );
            let events: Vec<_> = out
                .stdout
                .lines()
                .map(|line| {
                    registry()
                        .unwrap()
                        .check_line(line)
                        .unwrap_or_else(|error| panic!("{error}: {out:?}"));
                    let value = json::parse(line).unwrap();
                    assert_eq!(
                        value.get("authority"),
                        Some(&authority.envelope_json()),
                        "{out:?}"
                    );
                    value
                })
                .collect();
            assert!(!events.is_empty(), "argv={argv:?}: {out:?}");
            eprintln!(
                "source-draft argv={argv:?} exit={exit}\nstdout={}\nstderr={}",
                out.stdout, out.stderr
            );
            (exit, events)
        }

        fn open(&mut self, authority: &LaunchAuthority, name: &str) {
            let (exit, result) =
                self.bound(authority, &["draft", "new", name, "--date", DATE], None);
            assert_eq!(exit, 0, "{result:?}");
            assert_eq!(text(&result, "event"), "draft_opened");
        }

        fn fx_intent(&self, key: &str) -> String {
            format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"{key}","evidence":["{}"],"legs":[{{"side":"debit","account":"6100","amount":"100.00 EUR"}},{{"side":"credit","account":"2100","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                self.evidence, self.rate
            )
        }

        fn settlement_sources(&mut self) -> (Vec<String>, String) {
            self.owner(
                &["chart", "import", "-"],
                Some(r#"{"accounts":[{"code":"2990","name":"FX Conversion","type":"Liability","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#),
            );
            let targets = ["first-source-bill", "second-source-bill"]
                .into_iter()
                .map(|key| {
                    let input = self.fx_intent(key);
                    let posted = self.owner(&["post", "--intent", "-"], Some(&input));
                    text(field(&posted, "data"), "vid").to_string()
                })
                .collect();
            let rate = self.owner(
                &["fx", "rate", "add", "--from-json", "-"],
                Some(r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"13","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-15","retrieved_at_ns":1772712000000000001,"purpose":"settlement","source":"independent payment-date quote"}"#),
            );
            (targets, text(field(&rate, "data"), "oid").into())
        }

        fn settlement_intent(&self, key: &str, rate: &str, targets: &[String]) -> String {
            let legs = targets
                .iter()
                .zip([("40.00", "52.00"), ("60.00", "78.00")])
                .enumerate()
                .map(|(i, (target, (native, cash)))| {
                    format!(
                        r#"{{"side":"credit","account":"1000","amount":"{cash} USD","memo":"wire {i}"}},{{"side":"debit","account":"2100","amount":"{native} EUR","memo":"payable relief {i}","settles":[{{"entry":"{target}","ordinal":1,"amount":"{native} EUR"}}]}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"{key}","evidence":["{}"],"legs":[{legs}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{rate}"],"conversion_account":"2990","realized_fx_account":"4900"}}}}"#,
                self.evidence
            )
        }

        fn carrying_sources(&mut self, count: usize) -> (Vec<String>, String) {
            self.owner(
                &["chart", "import", "-"],
                Some(r#"{"accounts":[{"code":"3900","name":"FX conversion","type":"Equity","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#),
            );
            self.owner(
                &["party", "add", "-"],
                Some(r#"{"code":"VENDOR","kind":"Vendor","name":"Foreign supplier"}"#),
            );
            let mut targets = Vec::new();
            for index in 0..count {
                let input = format!(
                    r#"{{"effective_date":"{DATE}","idempotency_key":"source-bill-{index}","evidence":["{}"],"legs":[{{"side":"debit","account":"6100","amount":"100.00 EUR"}},{{"side":"credit","account":"2100","party":"VENDOR","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                    self.evidence, self.rate,
                );
                let posted = self.owner(&["post", "--intent", "-", "--yes"], Some(&input));
                targets.push(text(field(&posted, "data"), "vid").to_string());
            }
            let rate = self.owner(
                &["fx", "rate", "add", "--from-json", "-"],
                Some(r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"6","rate_den":"5","rounding":"HalfEven","as_of":"2026-03-15","retrieved_at_ns":1772712000000000000,"purpose":"settlement","source":"independently retained settlement quote"}"#),
            );
            (targets, text(field(&rate, "data"), "oid").to_string())
        }

        fn carrying_intent(&self, key: &str, targets: &[String], rate: &str) -> String {
            let legs = targets
                .iter()
                .map(|target| {
                    format!(
                        r#"{{"side":"credit","account":"1000","amount":"120.00 USD"}},{{"side":"debit","account":"2100","party":"VENDOR","amount":"100.00 EUR","settles":[{{"entry":"{target}","ordinal":1,"amount":"100.00 EUR"}}]}}"#,
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"{key}","evidence":["{}"],"legs":[{legs}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{rate}"],"conversion_account":"3900","realized_fx_account":"4900"}}}}"#,
                self.evidence,
            )
        }

        fn external_source(&mut self) -> String {
            self.external_source_with_mime(fa::EXTERNAL_SUBLEDGER_MIME)
        }

        fn external_source_with_mime(&mut self, mime: &str) -> String {
            let input = format!(
                r#"{{"feed":"vendor-ap","batch_key":"march-confined","effective_date":"{DATE}","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"100.00 USD"}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"100.00 USD"}}]}}"#,
                "01".repeat(32),
                "02".repeat(32)
            );
            let path = self
                .dir
                .parent()
                .unwrap()
                .join("retained-external-detail.bin");
            self.owner(
                &[
                    "subledger",
                    "detail",
                    "--input",
                    "-",
                    "--out",
                    path.to_str().unwrap(),
                ],
                Some(&input),
            );
            let retained = self.owner(
                &[
                    "document",
                    "add",
                    path.to_str().unwrap(),
                    "--kind",
                    "Workpaper",
                    "--mime",
                    mime,
                    "--grade",
                    "HumanUpload",
                ],
                None,
            );
            text(field(&retained, "data"), "oid").into()
        }

        fn journal(&self) -> fa::QueryRows {
            let fa::QuerySelection::Native(query) =
                fa::compile_query("MATCH (e:Entry) RETURN e,e._fa_payload AS payload ORDER BY e")
                    .unwrap()
                    .selection
            else {
                panic!("journal population must use a native query");
            };
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            self.book
                .query_native(&read_cap, &query, book_head(&self.book), None)
                .unwrap()
                .unwrap()
        }

        fn assert_access_only(
            &self,
            before: fgdb_types::CommitSeq,
            journal: &fa::QueryRows,
            authority: &LaunchAuthority,
            canonical_argv: &[&str],
            command: &str,
        ) {
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            let records = self.book.access_log(&read_cap, before).unwrap().unwrap();
            assert_eq!(records.len(), 1, "exactly one bound-command audit receipt");
            let access = &records[0];
            assert_eq!(access.record.command, command);
            assert_eq!(access.record.principal, authority.capability().holder());
            assert_eq!(
                access.record.capability_commitment,
                authority.capability().commitment().unwrap()
            );
            let requested: Vec<String> = canonical_argv
                .iter()
                .map(|arg| (*arg).to_string())
                .collect();
            assert_eq!(
                access.record.request_digest,
                fa::access_log::request_digest(&requested)
            );
            assert_eq!(access.observed_at, before);
            assert_eq!(access.recorded_at.0, before.0 + 1);
            assert_eq!(book_head(&self.book), access.recorded_at);
            assert_eq!(
                self.journal().rows,
                journal.rows,
                "no accounting journal payload changed"
            );
        }

        fn promote_exact(&mut self, cap: &Capability, name: &str, expected_count: usize) {
            let reviewed = self.book.draft_entries(cap, name).unwrap().unwrap();
            assert_eq!(reviewed.len(), expected_count);
            let promoted = self.owner(
                &[
                    "draft",
                    "promote",
                    name,
                    "--date",
                    DATE,
                    "--as",
                    "independent-controller",
                    "--yes",
                ],
                None,
            );
            assert_eq!(text(&promoted, "event"), "draft_promoted");
            let entries = field(field(&promoted, "data"), "entries").as_arr().unwrap();
            assert_eq!(entries.len(), reviewed.len());
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            for (id, expected) in entries.iter().zip(reviewed) {
                let vid = VId(u128::from_str_radix(id.as_str().unwrap(), 16).unwrap());
                let (posted, _) = self
                    .book
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(posted.proposal, expected.proposal);
                assert_eq!(posted.entry_digest, expected.entry_digest);
                assert_eq!(posted.proposal.principal_ref, cap.holder());
                assert_eq!(posted.proposal.branch_id, Id128::TRUNK);
            }
        }
    }

    #[test]
    fn post_only_draft_capability_plans_an_fx_purchase_from_its_named_rate() {
        let mut f = Fixture::new();
        let name = "fx-purchases";
        let (cap, authority) = f.agent("purchase-agent", Some(name));
        f.open(&authority, name);
        let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
        let intent = f.fx_intent("confined-purchase");
        let (exit, result) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&intent),
        );
        assert_eq!(exit, 0, "{result:?}");
        assert_eq!(text(&result, "event"), "draft_planned");
        let planned = text(field(&result, "data"), "entry");
        let vid = VId(u128::from_str_radix(planned, 16).unwrap());
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .read_entry(&read_cap, vid)
                .unwrap()
                .unwrap()
                .is_none(),
            "draft planning never posts its entry"
        );
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(reviewed.len(), 1);
        assert_eq!(reviewed[0].proposal.legs.len(), 2);
        assert!(
            reviewed[0]
                .proposal
                .legs
                .iter()
                .all(|leg| leg.base_amount.is_some())
        );
        for leg in &reviewed[0].proposal.legs {
            assert_eq!(leg.amount.mantissa, 10_000);
            assert_eq!(leg.base_amount.unwrap().mantissa, 11_000);
        }

        // This second append resolves a named entry retained only in this
        // draft. It must use the admitted draft's prefix, not a trunk read or
        // another draft's private members.
        let reversal = format!(
            r#"{{"class":"Reversal","effective_date":"{DATE}","idempotency_key":"confined-reversal","reverses":"{planned}","reason":"WrongAmount"}}"#
        );
        let (exit, reversed) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&reversal),
        );
        assert_eq!(exit, 0, "{reversed:?}");
        assert_eq!(text(&reversed, "event"), "draft_planned");
        let paired = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(paired.len(), 2);
        assert_eq!(paired[0].proposal, reviewed[0].proposal);
        let original = &paired[0].proposal;
        let reversal = &paired[1].proposal;
        assert_eq!(reversal.class, fa_model::EntryClass::REVERSAL);
        assert_eq!(reversal.base_totals, original.base_totals);
        assert_eq!(reversal.legs.len(), original.legs.len());
        for (source, undo) in original.legs.iter().zip(&reversal.legs) {
            assert_eq!(undo.account_ref, source.account_ref);
            assert_eq!(undo.amount, source.amount);
            assert_eq!(undo.base_amount, source.base_amount);
            assert_eq!(undo.dimension_set, source.dimension_set);
            assert_ne!(undo.side, source.side);
        }
        let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
        assert_eq!(
            field(field(&before, "data"), "rows"),
            field(field(&after, "data"), "rows")
        );
        f.promote_exact(&cap, name, 2);
    }

    #[test]
    fn post_only_draft_capability_plans_foreign_payments_with_exact_carrying_relief() {
        for count in [1, 2] {
            let mut f = Fixture::new();
            let (targets, rate) = f.settlement_sources();
            let name = "foreign-payments";
            let (cap, authority) = f.agent("foreign-payment-agent", Some(name));
            f.open(&authority, name);
            let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
            let intent = f.settlement_intent("confined-fx-payment", &rate, &targets[..count]);
            let (exit, planned) = f.bound(
                &authority,
                &["post", "--intent", "-", "--draft", name],
                Some(&intent),
            );
            assert_eq!(exit, 0, "{count} independent items: {planned:?}");
            assert_eq!(text(&planned, "event"), "draft_planned");
            let entries = f.book.draft_entries(&cap, name).unwrap().unwrap();
            assert_eq!(entries.len(), 1);
            let proposal = &entries[0].proposal;
            assert_eq!(proposal.legs.len(), count * 6);
            assert_eq!(
                proposal.base_totals.as_ref().unwrap().fx_law_oid,
                fa::FxLawId::SettlementCarryingBasis.oid()
            );
            let book_id = f.book.context().book_id;
            for (legs, (native, carried, cash, loss)) in proposal
                .legs
                .as_chunks::<6>()
                .0
                .iter()
                .zip([(4_000, 4_400, 5_200, 800), (6_000, 6_600, 7_800, 1_200)])
            {
                let applying = &legs[0];
                assert_eq!(applying.account_ref, fa_model::account_vid(book_id, "2100"));
                assert_eq!(applying.side, fa_money::Side::Debit);
                assert_eq!(applying.amount.mantissa, native);
                assert_eq!(applying.base_amount.unwrap().mantissa, carried);
                assert!(applying.memo.is_some());
                let paid = legs
                    .iter()
                    .find(|leg| leg.account_ref == fa_model::account_vid(book_id, "1000"))
                    .unwrap();
                assert_eq!(paid.side, fa_money::Side::Credit);
                assert_eq!(paid.amount.mantissa, cash);
                assert!(paid.memo.is_some());
                let realized = legs
                    .iter()
                    .find(|leg| leg.account_ref == fa_model::account_vid(book_id, "4900"))
                    .unwrap();
                assert_eq!(realized.side, fa_money::Side::Debit);
                assert_eq!(realized.amount.mantissa, loss);
            }
            let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
            assert_eq!(
                field(field(&before, "data"), "rows"),
                field(field(&after, "data"), "rows"),
                "source preparation and draft planning do not alter trunk"
            );
            let (exit, refused) = f.bound(&authority, &["entry", "show", &targets[0]], None);
            assert_eq!(exit, 7, "source identity is not a read grant: {refused:?}");
            assert_eq!(field(&refused, "coordinate"), &Json::Null);
            f.promote_exact(&cap, name, 1);
            let remaining = f.owner(&["open-items", "--account", "2100"], None);
            let mut amounts: Vec<_> = field(field(&remaining, "data"), "items")
                .as_arr()
                .unwrap()
                .iter()
                .map(|item| text(item, "open"))
                .filter(|amount| *amount != "0.00 EUR")
                .collect();
            amounts.sort_unstable();
            assert_eq!(
                amounts,
                if count == 1 {
                    vec!["100.00 EUR", "60.00 EUR"]
                } else {
                    vec!["40.00 EUR", "60.00 EUR"]
                }
            );
        }
    }

    #[test]
    fn post_only_draft_reversals_restore_and_reapply_exact_foreign_payments() {
        fn balances(event: &Json) -> std::collections::BTreeMap<(String, String), String> {
            field(field(event, "data"), "rows")
                .as_arr()
                .unwrap()
                .iter()
                .filter(|row| !text(row, "net").starts_with("0.00 "))
                .map(|row| {
                    let account = row.get("code").or_else(|| row.get("account")).unwrap();
                    let net = text(row, "net");
                    let unit = net.split_whitespace().last().unwrap();
                    (
                        (account.as_str().unwrap().to_string(), unit.to_string()),
                        net.to_string(),
                    )
                })
                .collect()
        }

        let mut f = Fixture::new();
        let (targets, rate) = f.settlement_sources();
        let before_payment = f.owner(&["tb", "--period", "FY2026-P03"], None);
        let before_functional = f.owner(&["tb", "--functional", "--period", "FY2026-P03"], None);
        let payment = f.settlement_intent("recorded-payment-for-undo", &rate, &targets[..1]);
        let posted = f.owner(&["post", "--intent", "-"], Some(&payment));
        let payment_id = text(field(&posted, "data"), "vid").to_string();
        let after_payment = f.owner(&["tb", "--period", "FY2026-P03"], None);
        let after_functional = f.owner(&["tb", "--functional", "--period", "FY2026-P03"], None);
        let evidence = f.evidence.clone();
        let mut target = payment_id;
        for (index, name) in ["undo-foreign-payment", "redo-foreign-payment"]
            .into_iter()
            .enumerate()
        {
            let (cap, authority) = f.agent(&format!("correction-agent-{index}"), Some(name));
            f.open(&authority, name);
            let argv = [
                "reverse",
                &target,
                "--reason",
                "WrongAmount",
                "--effective",
                DATE,
                "--evidence",
                &evidence,
                "--draft",
                name,
            ];
            let trunk_before = f.owner(&["tb", "--period", "FY2026-P03"], None);
            let (exit, planned) = f.bound(&authority, &argv, None);
            assert_eq!(exit, 0, "{planned:?}");
            assert_eq!(text(&planned, "event"), "draft_planned");
            let reversal_id = text(field(&planned, "data"), "entry").to_string();
            let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
            assert_eq!(reviewed.len(), 1);
            assert_eq!(reviewed[0].proposal.class, fa_model::EntryClass::REVERSAL);
            let source_vid = VId(u128::from_str_radix(&target, 16).unwrap());
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            let (source, _) = f
                .book
                .read_entry(&read_cap, source_vid)
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(reviewed[0].proposal.legs.len(), source.proposal.legs.len());
            for (undo, original) in reviewed[0].proposal.legs.iter().zip(&source.proposal.legs) {
                assert_eq!(undo.account_ref, original.account_ref);
                assert_eq!(undo.amount, original.amount);
                assert_eq!(undo.base_amount, original.base_amount);
                assert_ne!(undo.side, original.side);
                assert!(undo.settles.is_empty());
            }
            let after_plan = book_head(&f.book);
            let (exit, retry) = f.bound(&authority, &argv, None);
            assert_eq!(exit, 0, "{retry:?}");
            assert_eq!(text(field(&retry, "data"), "entry"), reversal_id);
            assert_eq!(book_head(&f.book), after_plan);
            let trunk_after = f.owner(&["tb", "--period", "FY2026-P03"], None);
            assert_eq!(
                field(field(&trunk_before, "data"), "rows"),
                field(field(&trunk_after, "data"), "rows")
            );
            f.promote_exact(&cap, name, 1);
            let after_promotion = book_head(&f.book);
            let (exit, retry) = f.bound(&authority, &argv, None);
            assert_eq!(exit, 0, "closed draft retry: {retry:?}");
            assert_eq!(text(field(&retry, "data"), "entry"), reversal_id);
            assert_eq!(book_head(&f.book), after_promotion);
            let mut changed_date = argv.to_vec();
            let date_index = changed_date
                .iter()
                .position(|arg| *arg == "--effective")
                .unwrap()
                + 1;
            changed_date[date_index] = "2026-03-16";
            let (exit, refused) = f.bound(&authority, &changed_date, None);
            assert_eq!(exit, 6, "a changed-date retry conflicts: {refused:?}");
            let mut changed_key = argv.to_vec();
            changed_key.extend(["--key", "new-correction-key"]);
            let (exit, refused) = f.bound(&authority, &changed_key, None);
            assert_eq!(
                exit, 3,
                "a closed draft cannot accept a new key: {refused:?}"
            );
            assert_eq!(book_head(&f.book), after_promotion);

            let trial_balance = f.owner(&["tb", "--period", "FY2026-P03"], None);
            let functional = f.owner(&["tb", "--functional", "--period", "FY2026-P03"], None);
            let expected = if index == 0 {
                &before_payment
            } else {
                &after_payment
            };
            let expected_functional = if index == 0 {
                &before_functional
            } else {
                &after_functional
            };
            assert_eq!(balances(&trial_balance), balances(expected));
            assert_eq!(balances(&functional), balances(expected_functional));
            let open = f.owner(&["open-items", "--account", "2100"], None);
            let source_item = field(field(&open, "data"), "items")
                .as_arr()
                .unwrap()
                .iter()
                .find(|item| text(item, "entry") == targets[0])
                .unwrap();
            assert_eq!(
                text(source_item, "open"),
                if index == 0 {
                    "100.00 EUR"
                } else {
                    "60.00 EUR"
                }
            );
            let (exit, denied) = f.bound(&authority, &["entry", "show", &target], None);
            assert_eq!(exit, 7, "source preparation grants no Read: {denied:?}");
            target = reversal_id;
        }
    }

    #[test]
    fn post_only_draft_reversals_refuse_poisoned_out_of_scope_targets_and_ancestry_before_decode() {
        use fa_model::symbols::{property, relation};
        use fgdb_types::CanonicalScalar;

        for ancestral in [false, true] {
            let mut f = Fixture::new_with_storage(true);
            let (targets, rate) = f.settlement_sources();
            let source = targets[0].clone();
            let target = if ancestral {
                let payment =
                    f.settlement_intent("payment-with-private-source", &rate, &targets[..1]);
                let posted = f.owner(&["post", "--intent", "-"], Some(&payment));
                text(field(&posted, "data"), "vid").to_string()
            } else {
                source.clone()
            };
            let name = "scoped-correction";
            let (cap, authority) = f.scoped_agent("scoped-correction-agent", Some(name), |cap| {
                cap.for_accounts(&["1000", "2100", "2990", "4900"]).unwrap()
            });
            f.open(&authority, name);

            // The forbidden bill has a permitted payable leg and a hidden
            // expense leg. Poison its payload through the real substrate;
            // metadata admission must reject it before any payload decode.
            drop(f.book);
            let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
            let cx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
            let mut db = runtime
                .block_on(fgdb::Database::open(
                    &cx.commit(),
                    &f.dir.join("store"),
                    fgdb::DatabaseKeys::new(
                        [0x6a; 32],
                        fgdb_types::ids::DatabaseSecurityNamespaceId([0x6b; 32]),
                        [0x6c; 32],
                    ),
                ))
                .unwrap();
            let mut poison = fgdb::WriteBatch::new(relation::DERIVED_FROM);
            poison.set_vertex_property(
                VId(u128::from_str_radix(&source, 16).unwrap()),
                property::FA_PAYLOAD,
                Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
            );
            runtime.block_on(db.write(&cx.commit(), poison)).unwrap();
            drop(db);
            f.book = Book::open_dir(
                &f.dir,
                BookKeys::for_development(0x6a),
                Entropy::deterministic(107),
            )
            .unwrap();

            let before = book_head(&f.book);
            let evidence = f.evidence.clone();
            let mut refusals = Vec::new();
            for selected in [target.as_str(), "00000000000000000000000000000001"] {
                let (exit, refused) = f.bound(
                    &authority,
                    &[
                        "reverse",
                        selected,
                        "--reason",
                        "WrongAmount",
                        "--effective",
                        DATE,
                        "--evidence",
                        &evidence,
                        "--draft",
                        name,
                    ],
                    None,
                );
                assert_eq!(exit, 2, "ancestral={ancestral}: {refused:?}");
                assert!(text(field(&refused, "data"), "message").contains("no admitted entry"));
                assert!(!format!("{refused:?}").contains("100.00"));
                assert!(!format!("{refused:?}").contains("payload"));
                // The draft container was already admitted before this
                // source-specific check; only its existing head is visible.
                assert_eq!(
                    field(field(&refused, "coordinate"), "known_at"),
                    &Json::Int(i128::from(before.0))
                );
                assert_eq!(book_head(&f.book), before);
                refusals.push(field(field(&refused, "data"), "refusal_id").clone());
            }
            assert_eq!(refusals[0], refusals[1]);
            assert!(
                f.book
                    .draft_entries(&cap, name)
                    .unwrap()
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn post_only_draft_reversal_ceiling_refusals_do_not_disclose_derived_source_amounts() {
        let mut f = Fixture::new();
        let private = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"private-reversal-source","legs":[{{"side":"debit","account":"6000","amount":"987654.32 USD"}},{{"side":"credit","account":"2000","amount":"987654.32 USD"}}]}}"#,
        );
        let evidence = f.evidence.clone();
        let posted = f.owner(
            &["post", "--intent", "-", "--evidence", &evidence],
            Some(&private),
        );
        let target = text(field(&posted, "data"), "vid").to_string();
        let name = "limited-correction";
        let usd = f.book.context().units.lookup("USD").unwrap();
        let (cap, authority) = f.scoped_agent("limited-correction-agent", Some(name), |cap| {
            cap.with_ceiling(usd, 100).unwrap()
        });
        f.open(&authority, name);
        let before = book_head(&f.book);
        let (exit, refused) = f.bound(
            &authority,
            &[
                "reverse",
                &target,
                "--reason",
                "WrongAmount",
                "--effective",
                DATE,
                "--evidence",
                &evidence,
                "--draft",
                name,
            ],
            None,
        );
        assert_eq!(exit, 7, "{refused:?}");
        assert!(text(field(&refused, "data"), "message").contains("scope or amount ceiling"));
        for secret in ["987654.32", "98765432"] {
            assert!(!format!("{refused:?}").contains(secret));
        }
        assert_eq!(
            field(field(&refused, "coordinate"), "known_at"),
            &Json::Int(i128::from(before.0))
        );
        assert_eq!(book_head(&f.book), before);
        assert!(
            f.book
                .draft_entries(&cap, name)
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn post_only_draft_capability_prepares_an_external_subledger_summary() {
        let mut f = Fixture::new();
        let source = f.external_source();
        let name = "external-summary";
        let (cap, authority) = f.agent("summary-agent", Some(name));
        f.open(&authority, name);
        let intent = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"confined-summary","external_subledger":"D:{source}"}}"#
        );
        let before = book_head(&f.book);
        let journal = f.journal();
        let argv = ["draft", "plan", name, "--intent", "-"];
        let (exit, refused) = f.bound(&authority, &argv, Some(&intent));
        assert_eq!(exit, 3, "unreviewed detail: {refused:?}");
        assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-192");
        assert_eq!(book_head(&f.book), before);
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .access_log(&read_cap, before)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert_eq!(f.journal().rows, journal.rows);
        assert!(
            f.book
                .draft_entries(&cap, name)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        f.owner(
            &["attest", "review", &source, "--as", "independent-reviewer"],
            None,
        );
        let (exit, planned) = f.bound(
            &authority,
            &["draft", "plan", name, "--intent", "-"],
            Some(&intent),
        );
        assert_eq!(exit, 0, "{planned:?}");
        assert_eq!(text(&planned, "event"), "draft_planned");
        let vid = VId(u128::from_str_radix(text(field(&planned, "data"), "entry"), 16).unwrap());
        assert!(
            f.book
                .read_entry(&read_cap, vid)
                .unwrap()
                .unwrap()
                .is_none()
        );
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(reviewed[0].proposal.legs.len(), 2);
        assert!(
            reviewed[0]
                .proposal
                .legs
                .iter()
                .all(|leg| leg.amount.mantissa == 10_000)
        );
        f.promote_exact(&cap, name, 1);
    }

    #[test]
    fn confined_source_routes_reach_native_admission_without_widening_direct_routes() {
        let mut f = Fixture::new();
        let name = "source-dispatch";
        let (_, authority) = f.agent("source-dispatch-agent", Some(name));
        let reg = registry().unwrap();
        let parse = |argv: &[&str]| {
            fa_cli::args::parse(
                &argv
                    .iter()
                    .map(|value| (*value).to_string())
                    .collect::<Vec<_>>(),
                &reg.value_flags(),
                &reg.switches(),
            )
            .unwrap()
        };
        for argv in [
            vec!["draft", "new", name],
            vec!["draft", "plan", name],
            vec!["draft", "discard", name],
            vec!["post", "--draft", name],
            vec!["invoice", "--draft", name],
            vec!["bill", "--draft", name],
            vec!["receipt", "--draft", name],
            vec!["payment", "--draft", name],
            vec!["batch", "--draft", name],
            vec!["subledger", "feed", "--draft", name],
            vec!["dispose", "--review-only"],
            vec!["dispose", "--review-out", "review.bin"],
        ] {
            let parsed = parse(&argv);
            assert_eq!(
                fa_cli::cli::bound_command_ops(argv[0], &parsed),
                Some(&[Op::Post][..]),
                "{argv:?}"
            );
            assert!(
                fa_cli::cli::bound_command_admissible(reg, argv[0], &parsed, &authority).is_ok(),
                "the typed handler must judge its own named source: {argv:?}"
            );
        }
        for argv in [
            vec!["post"],
            vec!["post", "--dry-run"],
            vec!["post", "--draft", name, "--scenario", "other"],
            vec!["dispose"],
            vec!["dispose", "--dry-run"],
            vec!["dispose", "--review-only", "--review", "aa"],
            vec!["subledger", "feed"],
            vec!["draft", "list"],
            vec!["entry", "show", "1"],
            vec!["document", "read", "1"],
            vec!["tb"],
        ] {
            assert!(
                fa_cli::cli::bound_command_admissible(reg, argv[0], &parse(&argv), &authority)
                    .is_err(),
                "source-only routes grant neither trunk publication nor general reads: {argv:?}"
            );
        }
    }

    #[test]
    fn subledger_draft_flag_never_falls_through_to_native_publication_or_reads() {
        let mut f = Fixture::new();
        for command in [
            vec![
                "subledger",
                "add",
                "AP",
                "--control",
                "2000",
                "--kind",
                "payables",
            ],
            vec!["subledger", "list"],
            vec!["subledger", "show", "AP"],
            vec!["subledger", "verify", "AP", "--as-of", DATE],
            vec!["subledger", "detail", "--input", "-"],
            vec!["subledger", "verify-feed", "1"],
            vec![
                "subledger",
                "reconcile-feed",
                "vendor-ap",
                "--control",
                "2000",
                "--as-of",
                DATE,
            ],
        ] {
            let mut argv = vec!["--book".into(), f.dir.to_string_lossy().into_owned()];
            argv.extend(command.iter().map(|arg| (*arg).to_string()));
            argv.extend(["--draft".into(), "must-not-publish".into(), "--json".into()]);
            let head = book_head(&f.book);
            let (exit, out) = fa_cli::cli::run(
                &argv,
                Books::Held {
                    book: &mut f.book,
                    dir: f.dir.clone(),
                },
                Files {
                    cwd: None,
                    stdin: Stdin::Missing,
                },
                true,
            );
            assert_eq!(exit, 2, "{command:?}: {out:?}");
            let refused = result_event(&out);
            assert!(text(field(&refused, "data"), "message").contains("--draft"));
            assert_eq!(field(&refused, "book"), &Json::Null);
            assert_eq!(field(&refused, "coordinate"), &Json::Null);
            assert_eq!(book_head(&f.book), head);
        }
    }

    #[test]
    fn typed_external_feed_drafts_with_post_only_and_rejects_other_draft_names() {
        let mut f = Fixture::new();
        let source = f.external_source();
        f.owner(
            &["attest", "review", &source, "--as", "independent-reviewer"],
            None,
        );
        let name = "typed-external-summary";
        let (cap, authority) = f.agent("typed-feed-agent", Some(name));
        f.open(&authority, name);
        for command in ["new", "discard"] {
            let before = book_head(&f.book);
            let (exit, refused) = f.bound(&authority, &["draft", command, "another-draft"], None);
            assert_eq!(exit, 7, "{refused:?}");
            assert_eq!(field(&refused, "book"), &Json::Null);
            assert_eq!(field(&refused, "coordinate"), &Json::Null);
            assert!(text(field(&refused, "data"), "message").contains("branch"));
            assert_eq!(book_head(&f.book), before);
        }
        let (exit, planned) = f.bound(
            &authority,
            &[
                "subledger",
                "feed",
                "--document",
                &source,
                "--date",
                DATE,
                "--key",
                "typed-source-summary",
                "--draft",
                name,
            ],
            None,
        );
        assert_eq!(exit, 0, "{planned:?}");
        assert_eq!(text(&planned, "event"), "draft_planned");
        let entries = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].proposal.legs.len(), 2);
        assert!(
            entries[0]
                .proposal
                .legs
                .iter()
                .all(|leg| leg.amount.mantissa == 10_000)
        );
        f.promote_exact(&cap, name, 1);

        let (_, unconfined) = f.agent("unconfined-disposal-reviewer", None);
        let head = book_head(&f.book);
        let (exit, refused) = f.bound(&unconfined, &["dispose", "--review-only"], None);
        assert_eq!(
            exit, 7,
            "an unconfined token receives no source admission: {refused:?}"
        );
        assert_eq!(field(&refused, "coordinate"), &Json::Null);
        assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
        assert_eq!(book_head(&f.book), head);
    }

    #[test]
    fn post_only_draft_capability_plans_a_carrying_value_payment() {
        let mut f = Fixture::new();
        let (targets, rate) = f.carrying_sources(1);
        let name = "foreign-payments";
        let (cap, authority) = f.agent("payment-agent", Some(name));
        f.open(&authority, name);
        let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
        let applies = format!("{}:1=100.00 EUR", targets[0]);
        let evidence = f.evidence.clone();
        let (exit, result) = f.bound(
            &authority,
            &[
                "payment",
                "--party",
                "VENDOR",
                "--number",
                "confined-payment",
                "--date",
                DATE,
                "--cash",
                "1000",
                "--payable",
                "2100",
                "--amount",
                "120.00 USD",
                "--applies",
                &applies,
                "--fx-rate",
                &rate,
                "--fx-law",
                "SettlementCarryingBasis",
                "--conversion",
                "3900",
                "--realized-fx",
                "4900",
                "--evidence",
                &evidence,
                "--draft",
                name,
            ],
            None,
        );
        assert_eq!(exit, 0, "{result:?}");
        assert_eq!(text(&result, "event"), "draft_planned");
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(reviewed.len(), 1);
        let proposal = &reviewed[0].proposal;
        assert_eq!(proposal.legs.len(), 6);
        let applying = proposal
            .legs
            .iter()
            .find(|leg| !leg.settles.is_empty())
            .unwrap();
        assert_eq!(applying.amount.mantissa, 10_000);
        assert_eq!(applying.base_amount.unwrap().mantissa, 11_000);
        assert_eq!(
            applying.settles[0].target.vid,
            VId(u128::from_str_radix(&targets[0], 16).unwrap()),
        );
        let realized = proposal
            .legs
            .iter()
            .find(|leg| leg.account_ref == fa_model::account_vid(f.book.context().book_id, "4900"))
            .unwrap();
        assert_eq!(realized.amount.mantissa, 1_000);
        assert_eq!(realized.side, fa_money::Side::Debit);
        let planned = VId(u128::from_str_radix(text(field(&result, "data"), "entry"), 16).unwrap());
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .read_entry(&read_cap, planned)
                .unwrap()
                .unwrap()
                .is_none()
        );
        let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
        assert_eq!(
            field(field(&before, "data"), "rows"),
            field(field(&after, "data"), "rows")
        );
        for args in [
            vec!["entry", "show", targets[0].as_str()],
            vec!["document", "read", rate.as_str()],
        ] {
            let (exit, refused) = f.bound(&authority, &args, None);
            assert_eq!(exit, 7, "{refused:?}");
            assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
            assert_eq!(field(&refused, "coordinate"), &Json::Null);
        }
        f.promote_exact(&cap, name, 1);
    }

    #[test]
    fn post_only_draft_capability_plans_a_group_of_carrying_value_payments() {
        let mut f = Fixture::new();
        let (targets, rate) = f.carrying_sources(2);
        let name = "foreign-payment-group";
        let (cap, authority) = f.agent("group-payment-agent", Some(name));
        f.open(&authority, name);
        let input = f.carrying_intent("confined-payment-group", &targets, &rate);
        let (exit, result) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&input),
        );
        assert_eq!(exit, 0, "{result:?}");
        assert_eq!(text(&result, "event"), "draft_planned");
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(reviewed.len(), 1);
        let applications = reviewed[0]
            .proposal
            .legs
            .iter()
            .filter(|leg| !leg.settles.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(applications.len(), 2);
        for (leg, target) in applications.iter().zip(&targets) {
            assert_eq!(
                leg.settles[0].target.vid,
                VId(u128::from_str_radix(target, 16).unwrap())
            );
            assert_eq!(leg.amount.mantissa, 10_000);
            assert_eq!(leg.base_amount.unwrap().mantissa, 11_000);
        }
        f.promote_exact(&cap, name, 1);
    }

    #[test]
    fn promotion_readmits_draft_carrying_settlement_after_trunk_consumes_its_source() {
        let mut f = Fixture::new();
        let (targets, rate) = f.carrying_sources(1);
        let name = "stale-foreign-payment";
        let (_, authority) = f.agent("stale-payment-agent", Some(name));
        f.open(&authority, name);
        let proposed = f.carrying_intent("reviewed-payment", &targets, &rate);
        let (exit, planned) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&proposed),
        );
        assert_eq!(exit, 0, "{planned:?}");
        let consumed = f.carrying_intent("separate-trunk-payment", &targets, &rate);
        f.owner(&["post", "--intent", "-", "--yes"], Some(&consumed));
        let before = book_head(&f.book);
        let mut argv = vec!["--book".to_string(), f.dir.to_string_lossy().into_owned()];
        argv.extend(
            [
                "draft",
                "promote",
                name,
                "--date",
                DATE,
                "--as",
                "independent-controller",
                "--yes",
                "--json",
            ]
            .map(str::to_string),
        );
        let (exit, out) = fa_cli::cli::run(
            &argv,
            Books::Held {
                book: &mut f.book,
                dir: f.dir.clone(),
            },
            Files {
                cwd: None,
                stdin: Stdin::Missing,
            },
            true,
        );
        assert!(matches!(exit, 3 | 6), "{out:?}");
        let refused = result_event(&out);
        assert_eq!(text(&refused, "event"), "error");
        assert_eq!(
            book_head(&f.book),
            before,
            "rejected promotion commits no partial effects"
        );
        let vid = VId(u128::from_str_radix(text(field(&planned, "data"), "entry"), 16).unwrap());
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .read_entry(&read_cap, vid)
                .unwrap()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn post_only_draft_capability_plans_a_subledger_application_into_its_draft() {
        let mut f = Fixture::new();
        let bill = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"retained-payable","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"100.00 USD"}},{{"side":"credit","account":"2000","amount":"100.00 USD"}}]}}"#,
            f.evidence
        );
        let posted = f.owner(&["post", "--intent", "-"], Some(&bill));
        let target = text(field(&posted, "data"), "vid").to_string();
        let target_vid = VId(u128::from_str_radix(&target, 16).unwrap());
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let (source, _) = f
            .book
            .read_entry(&read_cap, target_vid)
            .unwrap()
            .unwrap()
            .unwrap();
        let name = "payable-application";
        let (cap, authority) = f.agent("payment-agent", Some(name));
        f.open(&authority, name);
        let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
        let payment = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"confined-payment","evidence":["{}"],"legs":[{{"side":"debit","account":"2000","amount":"25.00 USD","settles":[{{"entry":"{target}","ordinal":1,"amount":"25.00 USD"}}]}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#,
            f.evidence
        );
        let (exit, result) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&payment),
        );
        assert_eq!(exit, 0, "{result:?}");
        assert_eq!(text(&result, "event"), "draft_planned");
        let planned = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(planned.len(), 1);
        let legs = &planned[0].proposal.legs;
        assert_eq!(legs.len(), 2);
        assert_eq!(legs[0].amount.mantissa, 2_500);
        assert_eq!(legs[1].amount, legs[0].amount);
        assert_eq!(legs[0].settles.len(), 1);
        let application = &legs[0].settles[0];
        assert_eq!(application.target.vid, target_vid);
        assert_eq!(application.target.entry_digest, source.entry_digest);
        assert_eq!(application.ordinal, 1);
        assert_eq!(application.amount.mantissa, 2_500);
        let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
        assert_eq!(
            field(field(&before, "data"), "rows"),
            field(field(&after, "data"), "rows")
        );
        let (exit, refusal) = f.bound(&authority, &["entry", "show", &target], None);
        assert_eq!(exit, 7, "{refusal:?}");
        assert_eq!(text(field(&refusal, "data"), "refusal_id"), "FA-REF-011");
        f.promote_exact(&cap, name, 1);
    }

    #[test]
    fn post_only_draft_capability_plans_a_carrying_fx_settlement() {
        for allocated in [false, true] {
            let mut f = Fixture::new();
            f.owner(&["chart", "import", "-"], Some(r#"{"accounts":[{"code":"3900","name":"FX Conversion","type":"Equity","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#));
            let purchase = f.fx_intent("retained-foreign-payable");
            let posted = f.owner(&["post", "--intent", "-"], Some(&purchase));
            let target = text(field(&posted, "data"), "vid").to_string();
            let target_vid = VId(u128::from_str_radix(&target, 16).unwrap());
            let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
            let (source, _) = f
                .book
                .read_entry(&read_cap, target_vid)
                .unwrap()
                .unwrap()
                .unwrap();
            if allocated {
                f.owner(&["chart", "import", "-"], Some(r#"{"accounts":[{"code":"2190","name":"Payable Valuation","type":"Liability","unit":"USD"},{"code":"6700","name":"Unrealized Loss","type":"Expense","unit":"USD"}]}"#));
                f.owner(&["period", "open", "FY2026-P04"], None);
                f.owner(
                    &[
                        "fx",
                        "routes",
                        "set",
                        "--route",
                        "2100:2190:6700",
                        "--effective-from",
                        DATE,
                        "--key",
                        "confined-valuation-route",
                        "--yes",
                    ],
                    None,
                );
                let closing = f.owner(&["fx", "rate", "add", "--from-json", "-"], Some(r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"12","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-31","retrieved_at_ns":1772712000000000000,"purpose":"period_close","source":"retained period-end quote"}"#));
                let closing_rate = format!("D:{}", text(field(&closing, "data"), "oid"));
                f.owner(
                    &[
                        "fx",
                        "revalue",
                        "--period",
                        "FY2026-P03",
                        "--account",
                        "2100",
                        "--rate",
                        &closing_rate,
                        "--key",
                        "confined-item-revaluation",
                        "--allocate-open-items",
                        "--yes",
                    ],
                    None,
                );
            }
            let payment_date = if allocated { "2026-04-05" } else { DATE };
            let law = if allocated {
                fa::FxLawId::SettlementAllocatedCarrying
            } else {
                fa::FxLawId::SettlementCarryingBasis
            };
            let quote = format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"12","rate_den":"10","rounding":"HalfEven","as_of":"{payment_date}","retrieved_at_ns":1772712000000000000,"purpose":"settlement","source":"independently retained settlement quote"}}"#
            );
            let settlement = f.owner(&["fx", "rate", "add", "--from-json", "-"], Some(&quote));
            let rate = text(field(&settlement, "data"), "oid").to_string();
            let payment = format!(
                r#"{{"effective_date":"{payment_date}","idempotency_key":"confined-fx-payment","evidence":["{}"],"legs":[{{"side":"debit","account":"2100","amount":"100.00 EUR","settles":[{{"entry":"{target}","ordinal":1,"amount":"100.00 EUR"}}]}},{{"side":"credit","account":"1000","amount":"120.00 USD"}}],"fx":{{"law":"{}","rates":["D:{rate}"],"conversion_account":"3900","realized_fx_account":"4900"}}}}"#,
                f.evidence,
                law.name()
            );
            let name = "foreign-payments";
            let (cap, authority) = f.agent("foreign-payment-agent", Some(name));
            f.open(&authority, name);
            let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
            let head = book_head(&f.book);
            let (exit, refused) = f.bound(
                &authority,
                &["post", "--intent", "-", "--draft", "another-draft"],
                Some(&payment),
            );
            assert_eq!(exit, 7, "{refused:?}");
            assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
            assert_eq!(book_head(&f.book), head);
            let (exit, result) = f.bound(
                &authority,
                &["post", "--intent", "-", "--draft", name],
                Some(&payment),
            );
            assert_eq!(exit, 0, "{result:?}");
            assert_eq!(text(&result, "event"), "draft_planned");
            let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
            assert_eq!(reviewed.len(), 1);
            let proposal = &reviewed[0].proposal;
            assert_eq!(proposal.legs.len(), if allocated { 8 } else { 6 });
            assert_eq!(proposal.base_totals.as_ref().unwrap().fx_law_oid, law.oid());
            if allocated {
                let (_, bytes) = proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
                    .unwrap();
                let basis = fa_model::FxSettlementValuationBasis::decode(bytes).unwrap();
                assert_eq!(basis.items.len(), 1);
                let release = &basis.items[0];
                assert_eq!(release.historical_relief.mantissa, 11_000);
                assert_eq!(release.total_relief.mantissa, 12_000);
                assert_eq!(release.valuation_relief.mantissa, 1_000);
                assert_eq!(
                    release.valuation_account,
                    fa_model::account_vid(f.book.context().book_id, "2190")
                );
                assert_eq!(
                    release.unrealized_account,
                    fa_model::account_vid(f.book.context().book_id, "6700")
                );
            }
            let control = &proposal.legs[0];
            assert_eq!(control.amount.mantissa, 10_000);
            assert_eq!(control.base_amount.unwrap().mantissa, 11_000);
            assert_eq!(control.settles.len(), 1);
            assert_eq!(control.settles[0].target.vid, target_vid);
            assert_eq!(control.settles[0].target.entry_digest, source.entry_digest);
            assert_eq!(control.settles[0].ordinal, 1);
            assert_eq!(control.settles[0].amount, control.amount);
            let cash = &proposal.legs[2];
            assert_eq!(
                cash.account_ref,
                fa_model::account_vid(f.book.context().book_id, "1000")
            );
            assert_eq!(cash.side, fa_money::Side::Credit);
            assert_eq!(cash.amount.mantissa, 12_000);
            let loss = &proposal.legs[4];
            assert_eq!(
                loss.account_ref,
                fa_model::account_vid(f.book.context().book_id, "4900")
            );
            assert_eq!(loss.side, fa_money::Side::Debit);
            assert_eq!(loss.amount.mantissa, 1_000);
            let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
            assert_eq!(
                field(field(&before, "data"), "rows"),
                field(field(&after, "data"), "rows")
            );
            for args in [
                vec!["entry", "show", target.as_str()],
                vec!["document", "read", rate.as_str()],
            ] {
                let (exit, refusal) = f.bound(&authority, &args, None);
                assert_eq!(exit, 7, "{refusal:?}");
                assert_eq!(text(field(&refusal, "data"), "refusal_id"), "FA-REF-011");
            }
            f.promote_exact(&cap, name, 1);
        }
    }

    #[test]
    fn post_only_draft_prepares_its_new_fx_invoice_and_payment_in_one_publication() {
        let mut f = Fixture::new();
        f.owner(&["chart", "import", "-"], Some(r#"{"accounts":[{"code":"3900","name":"FX Conversion","type":"Equity","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#));
        let quote = format!(
            r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"12","rate_den":"10","rounding":"HalfEven","as_of":"{DATE}","retrieved_at_ns":1772712000000000000,"purpose":"settlement","source":"independent payment quote"}}"#
        );
        let rate = f.owner(&["fx", "rate", "add", "--from-json", "-"], Some(&quote));
        let rate = text(field(&rate, "data"), "oid").to_string();
        let name = "new-invoice-and-payment";
        let (cap, authority) = f.agent("dependent-fx-agent", Some(name));
        f.open(&authority, name);
        f.owner(
            &["party", "add", "-"],
            Some(r#"{"code":"VENDOR","kind":"Vendor","name":"Draft Vendor"}"#),
        );
        let before = f.owner(&["tb", "--period", "FY2026-P03"], None);
        // Both entries name their documents, as `fa bill` and `fa payment` do.
        let purchase = f
            .fx_intent("new-draft-foreign-invoice")
            .replacen(
                '{',
                r#"{"document":{"kind":"bill","number":"B-1","party":"VENDOR"},"#,
                1,
            )
            .replace(
                r#""account":"2100""#,
                r#""account":"2100","party":"VENDOR""#,
            );
        let (exit, invoice) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&purchase),
        );
        assert_eq!(exit, 0, "{invoice:?}");
        let target = text(field(&invoice, "data"), "entry").to_string();
        let target_vid = VId(u128::from_str_radix(&target, 16).unwrap());
        let source = f.book.draft_entries(&cap, name).unwrap().unwrap()[0].clone();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .read_entry(&read_cap, target_vid)
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert_eq!(source.proposal.legs[1].amount.mantissa, 10_000);
        assert_eq!(
            source.proposal.legs[1].base_amount.unwrap().mantissa,
            11_000
        );

        let payment = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"new-draft-fx-payment","evidence":["{}"],"document":{{"kind":"payment","number":"PAY-1"}},"legs":[{{"side":"debit","account":"2100","party":"VENDOR","amount":"100.00 EUR","settles":[{{"entry":"{target}","ordinal":1,"amount":"100.00 EUR"}}]}},{{"side":"credit","account":"1000","amount":"120.00 USD"}}],"fx":{{"law":"SettlementCarryingBasis","rates":["D:{rate}"],"conversion_account":"3900","realized_fx_account":"4900"}}}}"#,
            f.evidence,
        );
        let (exit, planned) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&payment),
        );
        assert_eq!(exit, 0, "{planned:?}");
        assert_eq!(text(&planned, "event"), "draft_planned");
        let payment_vid =
            VId(u128::from_str_radix(text(field(&planned, "data"), "entry"), 16).unwrap());
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        assert_eq!(reviewed.len(), 2);
        assert_eq!(reviewed[0], source);
        let p = &reviewed[1].proposal;
        assert_eq!(p.legs.len(), 6);
        assert_eq!(
            p.base_totals.as_ref().unwrap().fx_law_oid,
            fa::FxLawId::SettlementCarryingBasis.oid()
        );
        assert_eq!(p.legs[0].amount.mantissa, 10_000);
        assert_eq!(p.legs[0].base_amount.unwrap().mantissa, 11_000);
        assert_eq!(p.legs[0].settles[0].target, source.entry_ref(target_vid));
        assert_eq!(p.legs[0].settles[0].ordinal, 1);
        assert_eq!(p.legs[2].amount.mantissa, 12_000);
        assert_eq!(p.legs[2].side, fa_money::Side::Credit);
        assert_eq!(p.legs[4].amount.mantissa, 1_000);
        assert_eq!(p.legs[4].side, fa_money::Side::Debit);
        for vid in [target_vid, payment_vid] {
            assert!(
                f.book
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
        }
        let after = f.owner(&["tb", "--period", "FY2026-P03"], None);
        assert_eq!(
            field(field(&before, "data"), "rows"),
            field(field(&after, "data"), "rows")
        );

        let (exit, retry) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&payment),
        );
        assert_eq!(exit, 0, "{retry:?}");
        assert_eq!(
            field(field(&retry, "data"), "already_recorded"),
            &Json::Bool(true)
        );
        assert_eq!(
            text(field(&retry, "data"), "control_entry"),
            text(field(&planned, "data"), "control_entry")
        );
        let retained = f.book.draft(&read_cap, name).unwrap().unwrap().unwrap();
        let duplicate = payment
            .replace("new-draft-fx-payment", "second-relief-of-new-invoice")
            .replace("PAY-1", "PAY-2");
        let (exit, refused) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&duplicate),
        );
        assert_eq!(exit, 3, "{refused:?}");
        assert_eq!(
            text(field(&refused, "data"), "refusal_id"),
            fa_journal::refusal::code::SETTLE_SHAPE
        );
        assert_eq!(
            f.book.draft(&read_cap, name).unwrap().unwrap().unwrap(),
            retained
        );
        assert_eq!(f.book.draft_entries(&cap, name).unwrap().unwrap(), reviewed);

        f.promote_exact(&cap, name, 2);
        let source_at = f
            .book
            .read_entry(&read_cap, target_vid)
            .unwrap()
            .unwrap()
            .unwrap()
            .1;
        let settlement_at = f
            .book
            .read_entry(&read_cap, payment_vid)
            .unwrap()
            .unwrap()
            .unwrap()
            .1;
        assert_eq!(
            source_at, settlement_at,
            "one atomic accounting publication"
        );
        let verified = f
            .book
            .verify_fx_conversions(&read_cap, None)
            .unwrap()
            .unwrap();
        assert!(verified.is_green(), "{:?}", verified.drift);
    }

    #[test]
    fn promotion_readmits_a_post_only_draft_against_current_trunk() {
        let mut f = Fixture::new();
        let bill = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"promotion-payable","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"100.00 USD"}},{{"side":"credit","account":"2000","amount":"100.00 USD"}}]}}"#,
            f.evidence
        );
        let posted = f.owner(&["post", "--intent", "-"], Some(&bill));
        let target = text(field(&posted, "data"), "vid").to_string();
        let payment = |key: &str, amount: &str, evidence: &str| {
            format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"{key}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"2000","amount":"{amount} USD","settles":[{{"entry":"{target}","ordinal":1,"amount":"{amount} USD"}}]}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
            )
        };
        let name = "current-payable";
        let (cap, authority) = f.agent("current-payment-agent", Some(name));
        f.open(&authority, name);
        let draft_payment = payment("draft-eighty", "80.00", &f.evidence);
        let (exit, result) = f.bound(
            &authority,
            &["post", "--intent", "-", "--draft", name],
            Some(&draft_payment),
        );
        assert_eq!(exit, 0, "{result:?}");
        let planned_vid =
            VId(u128::from_str_radix(text(field(&result, "data"), "entry"), 16).unwrap());
        let validate = ["draft", "plan", name];
        let canonical = ["draft", "plan", name, "--json"];
        let before = book_head(&f.book);
        let journal = f.journal();
        let (exit, reply) = f.bound(&authority, &validate, None);
        assert_eq!(exit, 0, "{reply:?}");
        assert_eq!(text(&reply, "event"), "draft_preview");
        assert_eq!(field(field(&reply, "data"), "member_count"), &Json::Int(1));
        f.assert_access_only(before, &journal, &authority, &canonical, "draft plan");
        let concurrent_payment = payment("trunk-thirty", "30.00", &f.evidence);
        f.owner(&["post", "--intent", "-"], Some(&concurrent_payment));
        let before = book_head(&f.book);
        let journal = f.journal();
        let (exit, reply) = f.bound(&authority, &validate, None);
        assert_eq!(exit, 3, "{reply:?}");
        assert_eq!(text(field(&reply, "data"), "refusal_id"), "FA-REF-072");
        assert!(!reply.render().contains("70.00"));
        assert!(!reply.render().contains(&target));
        f.assert_access_only(before, &journal, &authority, &canonical, "draft plan");
        // Appending a small payment replays the earlier
        // stale application. It cannot disclose more than validation did.
        let extra = payment("next-payment", "1.00", &f.evidence);
        let before_append = book_head(&f.book);
        let (exit, denied) = f.bound(
            &authority,
            &["draft", "plan", name, "--intent", "-"],
            Some(&extra),
        );
        assert_eq!(exit, 3, "{denied:?}");
        assert_eq!(text(field(&denied, "data"), "refusal_id"), "FA-REF-072");
        assert!(!denied.render().contains("70.00"));
        assert!(!denied.render().contains(&target));
        assert_eq!(book_head(&f.book), before_append);
        let head = book_head(&f.book);
        let journal = f.journal();
        let reviewed = f.book.draft_entries(&cap, name).unwrap().unwrap();
        let promoter = Capability::embedded(
            principal_vid("independent-controller"),
            &["read", "approve"],
        )
        .unwrap();
        let refusal = f
            .book
            .promote_draft(
                promoter,
                name,
                DateDay::parse(DATE).unwrap(),
                "Re-admit the reviewed payment against current retained applications",
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, "FA-REF-072", "{refusal:?}");
        assert!(refusal.message.contains("70.00"));
        assert!(refusal.message.contains(&target));
        assert_eq!(book_head(&f.book), head);
        assert_eq!(f.journal().rows, journal.rows);
        assert_eq!(f.book.draft_entries(&cap, name).unwrap().unwrap(), reviewed);
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .read_entry(&read_cap, planned_vid)
                .unwrap()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn post_only_draft_capability_prepares_and_appends_a_disposal_review() {
        for law in ["FIFO", "SpecificId"] {
            let mut f = Fixture::new();
            f.owner(&["chart", "import", "-"], Some(r#"{"accounts":[{"code":"1400","name":"Inventory","type":"Asset","unit":"any"},{"code":"1499","name":"Quantity offset","type":"Equity","unit":"SHARE"},{"code":"5100","name":"Cost of goods sold","type":"Expense","unit":"USD"}]}"#));
            f.owner(
                &[
                    "chart",
                    "lot-policy",
                    "set",
                    "--account",
                    "1400",
                    "--law",
                    law,
                    "--regime",
                    "US-GAAP",
                    "--date",
                    DATE,
                    "--key",
                    "governed-lots",
                ],
                None,
            );
            let evidence = f.evidence.clone();
            let acquisition = format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"selected-acquisition","legs":[{{"side":"debit","account":"1400","amount":"10.000000 SHARE"}},{{"side":"credit","account":"1499","amount":"10.000000 SHARE"}},{{"side":"debit","account":"1400","amount":"100.00 USD"}},{{"side":"credit","account":"1000","amount":"100.00 USD"}}]}}"#
            );
            let acquired = f.owner(
                &["post", "--intent", "-", "--evidence", &evidence],
                Some(&acquisition),
            );
            let acquisition_id = text(field(&acquired, "data"), "vid").to_string();
            let name = "selected-disposal";
            let (cap, authority) = f.agent("lot-agent", Some(name));
            for subcommand in ["new", "discard"] {
                let before = book_head(&f.book);
                let (exit, refused) = f.bound(
                    &authority,
                    &["draft", subcommand, "another-draft", "--date", "not-a-date"],
                    None,
                );
                assert_eq!(
                    exit, 7,
                    "branch admission precedes default-date observation/parsing: {refused:?}"
                );
                assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
                assert_eq!(field(&refused, "coordinate"), &Json::Null);
                assert_eq!(book_head(&f.book), before);
            }
            f.open(&authority, name);
            let target = format!("{acquisition_id}:0");
            let mut args = vec![
                "dispose",
                "--account",
                "1400",
                "--quantity",
                "3.000000 SHARE",
                "--quantity-offset",
                "1499",
                "--cost-offset",
                "5100",
                "--date",
                DATE,
                "--key",
                "selected-disposal",
                "--evidence",
                &evidence,
                "--review-only",
            ];
            if law == "SpecificId" {
                args.extend(["--target", &target]);
            }
            let reg = registry().unwrap();
            let parsed = fa_cli::args::parse(
                &args
                    .iter()
                    .map(|arg| (*arg).to_string())
                    .collect::<Vec<_>>(),
                &reg.value_flags(),
                &reg.switches(),
            )
            .unwrap();
            assert_eq!(
                fa_cli::cli::bound_command_admissible(reg, "dispose", &parsed, &authority).unwrap(),
                &[Op::Post]
            );
            let before = book_head(&f.book);
            let journal = f.journal();
            let (exit, reviewed) = f.bound(&authority, &args, None);
            assert_eq!(exit, 0, "{law}: {reviewed:?}");
            assert_eq!(text(&reviewed, "event"), "lot_disposal_review");
            // The receipt contract orders positionals, sorted value flags,
            // then sorted switches; it does not hash the caller's flag order.
            let mut canonical = vec![
                "dispose",
                "--account",
                "1400",
                "--cost-offset",
                "5100",
                "--date",
                DATE,
                "--evidence",
                &evidence,
                "--key",
                "selected-disposal",
                "--quantity",
                "3.000000 SHARE",
                "--quantity-offset",
                "1499",
            ];
            if law == "SpecificId" {
                canonical.extend(["--target", &target]);
            }
            canonical.extend(["--json", "--review-only"]);
            f.assert_access_only(before, &journal, &authority, &canonical, "dispose");
            assert!(
                f.book
                    .draft_entries(&cap, name)
                    .unwrap()
                    .unwrap()
                    .is_empty()
            );
            let data = field(&reviewed, "data");
            let batch = format!(
                r#"{{"idempotency_key":"selected-review-batch","intents":[{{"review":"{}","review_digest":"{}"}}]}}"#,
                text(data, "bytes"),
                text(data, "review_digest")
            );
            let (exit, planned) = f.bound(
                &authority,
                &["batch", "--intent", "-", "--draft", name],
                Some(&batch),
            );
            assert_eq!(exit, 0, "{law}: {planned:?}");
            assert_eq!(text(&planned, "event"), "draft_planned");
            let entries = f.book.draft_entries(&cap, name).unwrap().unwrap();
            assert_eq!(entries.len(), 1);
            let proposal = &entries[0].proposal;
            assert_eq!(proposal.legs.len(), 4);
            assert_eq!(proposal.legs[0].amount.mantissa, 3_000_000);
            assert_eq!(proposal.legs[2].amount.mantissa, 3_000);
            let basis = proposal.lot_disposal_basis().unwrap().unwrap();
            assert_eq!(basis.specific_ids.len(), usize::from(law == "SpecificId"));
            let vid = VId(u128::from_str_radix(&acquisition_id, 16).unwrap());
            if law == "SpecificId" {
                let read_cap =
                    fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
                let (entry, _) = f.book.read_entry(&read_cap, vid).unwrap().unwrap().unwrap();
                assert_eq!(basis.specific_ids, vec![(entry.entry_ref(vid), 0)]);
            }
            let (exit, denied) = f.bound(&authority, &["entry", "show", &acquisition_id], None);
            assert_eq!(exit, 7, "{denied:?}");
            assert_eq!(text(field(&denied, "data"), "refusal_id"), "FA-REF-011");
            f.promote_exact(&cap, name, 1);
        }
    }

    #[test]
    fn source_derived_refusal_discloses_no_other_account_balance() {
        let mut f = Fixture::new();
        let private = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"private-opening","legs":[{{"side":"debit","account":"6000","amount":"987654.32 USD"}},{{"side":"credit","account":"2000","amount":"987654.32 USD"}}]}}"#
        );
        let evidence = f.evidence.clone();
        f.owner(
            &["post", "--intent", "-", "--evidence", &evidence],
            Some(&private),
        );
        // The bytes are canonical detail, but this generic document has not
        // been retained under the declared external-subledger media contract.
        let source = f.external_source_with_mime("application/octet-stream");
        let name = "wrong-purpose-detail";
        let (_, authority) = f.agent("wrong-purpose-agent", Some(name));
        f.open(&authority, name);
        let intent = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"wrong-purpose-summary","external_subledger":"D:{source}"}}"#
        );
        let argv = ["draft", "plan", name, "--intent", "-"];
        let before = book_head(&f.book);
        let journal = f.journal();
        let (exit, refused) = f.bound(&authority, &argv, Some(&intent));
        assert_eq!(exit, 7, "{refused:?}");
        assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
        assert!(!format!("{refused:?}").contains("987654.32"));
        assert!(!format!("{refused:?}").contains("98765432"));
        assert_eq!(book_head(&f.book), before);
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            f.book
                .access_log(&read_cap, before)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert_eq!(f.journal().rows, journal.rows);
    }

    #[test]
    fn branch_reports_admit_whole_book_reach_before_recording_access() {
        let mut f = Fixture::new();
        f.owner(&["scenario", "fork", "retained"], None);
        f.owner(&["draft", "new", "prepared"], None);
        let issuer = Capability::embedded(
            principal_vid("report-issuer"),
            &["read", "issue_capability"],
        )
        .unwrap();
        let holder = "scoped-scenario-reader";
        let secret = [0x2c; 32];
        let scoped = Capability::new(
            principal_vid(holder),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .holder_bound(possession_digest(&secret));
        f.book
            .issue_capability(
                issuer,
                scoped.clone(),
                DateDay::parse(DATE).unwrap(),
                b"issue-scoped-scenario-reader",
                "Read March activity",
            )
            .unwrap()
            .unwrap();
        let token = CapabilityToken::new(holder, scoped, secret).unwrap();
        let authority = LaunchAuthority::from_token(f.dir.clone(), None, &token).unwrap();

        let trunk = ["tb", "--period", "FY2026-P03", "--activity"];
        let (exit, report) = f.bound(&authority, &trunk, None);
        assert_eq!(exit, 0, "{report:?}");
        assert_eq!(text(&report, "event"), "trial_balance");

        let head = book_head(&f.book);
        for branch in [
            "scenario:retained",
            "scenario:missing",
            "draft:prepared",
            "draft:missing",
        ] {
            let flag_args = [trunk.as_slice(), &["--branch", branch]].concat();
            let query =
                format!("CALL fa.trial_balance FOR PERIOD 'FY2026-P03' AT BRANCH '{branch}'");
            for args in [flag_args.as_slice(), &["query", query.as_str()]] {
                let (exit, refused) = f.bound(&authority, args, None);
                assert_eq!(exit, 7, "{args:?}: {refused:?}");
                assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
                assert_eq!(field(&refused, "book"), &Json::Null);
                assert_eq!(field(&refused, "coordinate"), &Json::Null);
                assert_eq!(book_head(&f.book), head, "{args:?}: appended a commit");
            }
        }
    }

    #[test]
    fn draft_report_checks_expiry_at_trunk_instead_of_the_rehearsed_frontier() {
        let mut f = Fixture::new();
        f.owner(&["draft", "new", "review"], None);
        let intent = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"review-expense","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"25.00 USD"}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#,
            f.evidence
        );
        f.owner(
            &["post", "--draft", "review", "--intent", "-"],
            Some(&intent),
        );
        let issuer = Capability::embedded(
            principal_vid("report-issuer"),
            &["read", "issue_capability"],
        )
        .unwrap();
        let holder = "expiring-draft-reader";
        let secret = [0x2d; 32];
        // Issuance and delivery audit consume one sequence apiece on trunk.
        // The draft posting advances only the scratch book to the expiry.
        let expiry = fgdb_types::CommitSeq(book_head(&f.book).0 + 3);
        let capability = Capability::new(
            principal_vid(holder),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .expiring_at(expiry)
        .holder_bound(possession_digest(&secret));
        f.book
            .issue_capability(
                issuer,
                capability.clone(),
                DateDay::parse(DATE).unwrap(),
                b"issue-draft-report-reader",
                "Review the draft before the next trunk publication",
            )
            .unwrap()
            .unwrap();
        let token = CapabilityToken::new(holder, capability, secret).unwrap();
        let authority = LaunchAuthority::from_token(f.dir.clone(), None, &token).unwrap();

        let before = book_head(&f.book);
        let journal = f.journal();
        let (exit, report) = f.bound(
            &authority,
            &["tb", "--branch", "draft:review", "--period", "FY2026-P03"],
            None,
        );
        assert_eq!(exit, 0, "{report:?}");
        assert_eq!(text(&report, "event"), "trial_balance");
        let coordinate = field(&report, "coordinate");
        assert_eq!(text(coordinate, "branch"), "draft:review");
        assert!(
            matches!(field(coordinate, "known_at"), Json::Int(at) if *at >= i128::from(expiry.0))
        );
        let Json::Arr(rows) = field(field(&report, "data"), "rows") else {
            panic!("expected trial balance rows");
        };
        assert!(
            rows.iter()
                .any(|row| text(row, "code") == "6000" && text(row, "debits") == "25.00 USD")
        );
        f.assert_access_only(
            before,
            &journal,
            &authority,
            &[
                "tb",
                "--branch",
                "draft:review",
                "--period",
                "FY2026-P03",
                "--json",
            ],
            "tb",
        );
        assert!(book_head(&f.book) < expiry);
    }

    #[test]
    fn scenario_aging_uses_branch_chart_with_a_reader_issued_after_fork() {
        let mut f = Fixture::new();
        f.owner(&["chart", "role", "1000", "receivable"], None);
        let intent = format!(
            r#"{{"effective_date":"{DATE}","idempotency_key":"branch-owing","evidence":["{}"],"legs":[{{"side":"debit","account":"1000","amount":"25.00 USD"}},{{"side":"credit","account":"2000","amount":"25.00 USD"}}]}}"#,
            f.evidence
        );
        f.owner(&["post", "--intent", "-"], Some(&intent));
        f.owner(&["scenario", "fork", "prior-chart"], None);
        f.owner(&["chart", "role", "1000", "receivable", "--remove"], None);
        let issuer = Capability::embedded(
            principal_vid("report-issuer"),
            &["read", "issue_capability"],
        )
        .unwrap();
        let holder = "scenario-aging-reader";
        let secret = [0x2e; 32];
        let reader = Capability::new(
            principal_vid(holder),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .holder_bound(possession_digest(&secret));
        f.book
            .issue_capability(
                issuer,
                reader.clone(),
                DateDay::parse(DATE).unwrap(),
                b"issue-scenario-aging-reader",
                "Read the earlier chart and aging",
            )
            .unwrap()
            .unwrap();
        let token = CapabilityToken::new(holder, reader, secret).unwrap();
        let authority = LaunchAuthority::from_token(f.dir.clone(), None, &token).unwrap();

        let (exit, trunk) = f.bound(&authority, &["gl", "aging", "ar", "--as-of", DATE], None);
        assert_eq!(exit, 2, "{trunk:?}");
        assert!(
            text(field(&trunk, "data"), "message").contains("no account holds the receivable role")
        );
        for (basis, event_name) in [("effective-date", "aging"), ("due-date", "due_date_aging")] {
            let head = book_head(&f.book);
            let (exit, report) = f.bound(
                &authority,
                &[
                    "gl",
                    "aging",
                    "ar",
                    "--as-of",
                    DATE,
                    "--basis",
                    basis,
                    "--branch",
                    "scenario:prior-chart",
                ],
                None,
            );
            assert_eq!(exit, 0, "{basis}: {report:?}");
            assert_eq!(text(&report, "event"), event_name);
            assert_eq!(text(field(&report, "data"), "account"), "1000");
            assert_eq!(
                text(field(&report, "coordinate"), "branch"),
                "scenario:prior-chart"
            );
            assert_eq!(book_head(&f.book).0, head.0 + 1);
        }
        let base = [
            "gl",
            "aging",
            "--as-of",
            DATE,
            "--branch",
            "scenario:prior-chart",
            "--reconcile",
        ];
        for (flags, expected_events) in [
            (&["--account", "1000"][..], &["aging_reconciled"][..]),
            (
                &["--account", "1000", "--basis", "due-date"][..],
                &["due_date_aging", "aging_reconciled"][..],
            ),
            (
                &["--account", "1000,2000"][..],
                &["aging_portfolio_reconciled"][..],
            ),
        ] {
            let head = book_head(&f.book);
            let argv = [base.as_slice(), flags].concat();
            let (exit, events) = f.bound_events(&authority, &argv, None);
            assert_eq!(exit, 0, "{flags:?}: {events:?}");
            assert_eq!(
                events
                    .iter()
                    .map(|event| text(event, "event"))
                    .collect::<Vec<_>>(),
                expected_events
            );
            let report = events.last().unwrap();
            assert_eq!(
                text(field(report, "coordinate"), "branch"),
                "scenario:prior-chart"
            );
            let data = field(report, "data");
            assert_eq!(field(data, "reconciled"), &Json::Bool(true));
            let account = if let Some(accounts) = data.get("accounts") {
                let accounts = accounts.as_arr().unwrap();
                assert_eq!(accounts.len(), 2);
                accounts
                    .iter()
                    .find(|row| text(row, "account") == "1000")
                    .unwrap()
            } else {
                assert_eq!(text(data, "account"), "1000");
                data
            };
            let [usd] = field(account, "rows").as_arr().unwrap() else {
                panic!("expected one USD row: {report:?}");
            };
            assert_eq!(text(usd, "posted_debits"), "25.00 USD");
            assert_eq!(text(usd, "open_debits"), "25.00 USD");
            assert_eq!(book_head(&f.book).0, head.0 + 1);
        }
    }

    #[test]
    fn account_role_scope_requires_explicit_coordinate_for_a_known_at_bound() {
        let mut f = Fixture::new();
        f.owner(&["chart", "role", "1000", "receivable"], None);
        let head = book_head(&f.book);
        let reader = Capability::embedded(principal_vid("historical-role-reader"), &["read"])
            .unwrap()
            .known_at_most(head);
        let scope = f
            .book
            .read_scope(reader.holder(), &reader)
            .unwrap()
            .unwrap();
        let Err(native_refusal) = f.book.account_roles(None, &reader).unwrap() else {
            panic!("the native role reader must require an explicit coordinate");
        };
        let Err(scoped_refusal) = scope.account_roles(None).unwrap() else {
            panic!("the read scope accepted HEAD with a historical-only reader");
        };
        assert_eq!(scoped_refusal.code, native_refusal.code);
        let Err(whole_book_refusal) = scope.admit_whole_book(None).unwrap() else {
            panic!("whole-book admission accepted HEAD with a historical-only reader");
        };
        assert_eq!(whole_book_refusal.code, native_refusal.code);
        assert_eq!(scope.admit_whole_book(Some(head)).unwrap().unwrap(), head);
        let (at, roles) = scope.account_roles(Some(head)).unwrap().unwrap();
        assert_eq!(at, head);
        assert_eq!(
            roles,
            f.book
                .account_roles(Some(head), &reader)
                .unwrap()
                .unwrap()
                .1
        );
    }

    #[test]
    fn scenario_cash_flow_uses_trunk_authority_and_the_forked_ledger() {
        let mut f = Fixture::new();
        let rules = r#"{"name":"receipt-policy","cash_accounts":["1000"],"account_rules":[{"account":"2000","activity":"financing"}]}"#;
        let plan_path = f.dir.with_extension("cash-policy.plan");
        let plan_path = plan_path.to_str().unwrap();
        let reviewed = f.owner(
            &[
                "cash-policy",
                "define",
                "--file",
                "-",
                "--policy-version",
                "1",
                "--from",
                "2026-03-01",
                "--key",
                "scenario-receipt-policy",
                "--plan-out",
                plan_path,
            ],
            Some(rules),
        );
        let proposal = text(field(&reviewed, "data"), "proposal_digest");
        let first_key = f.register_key("cash-reviewer-one");
        let second_key = f.register_key("cash-reviewer-two");
        let first = f.owner(
            &[
                "approve",
                "--proposal",
                proposal,
                "--as",
                "cash-reviewer-one",
                "--sign-key",
                &first_key,
            ],
            None,
        );
        let second = f.owner(
            &[
                "approve",
                "--proposal",
                proposal,
                "--as",
                "cash-reviewer-two",
                "--sign-key",
                &second_key,
            ],
            None,
        );
        f.owner(
            &[
                "cash-policy",
                "activate",
                "--plan",
                plan_path,
                "--digest",
                proposal,
                "--approval",
                text(field(&first, "data"), "approval_vid"),
                "--approval",
                text(field(&second, "data"), "approval_vid"),
                "--yes",
            ],
            None,
        );
        let post_receipt = |f: &mut Fixture, key: &str, amount: &str| {
            let intent = format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"{key}","evidence":["{}"],"legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"2000","amount":"{amount} USD"}}]}}"#,
                f.evidence
            );
            f.owner(&["post", "--intent", "-"], Some(&intent))
        };
        let posted = post_receipt(&mut f, "cash-receipt-before-fork", "25.00");
        let digest = text(field(&posted, "data"), "entry_digest");
        f.owner(&["scenario", "fork", "prior-cash"], None);
        let later = post_receipt(&mut f, "cash-receipt-after-fork", "12.00");
        let later_digest = text(field(&later, "data"), "entry_digest");

        let issuer = Capability::embedded(
            principal_vid("cash-report-issuer"),
            &["read", "issue_capability"],
        )
        .unwrap();
        let holder = "scenario-cash-reader";
        let secret = [0x2f; 32];
        let reader = Capability::new(
            principal_vid(holder),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .holder_bound(possession_digest(&secret));
        f.book
            .issue_capability(
                issuer,
                reader.clone(),
                DateDay::parse(DATE).unwrap(),
                b"issue-scenario-cash-reader",
                "Read the earlier scenario cash movements",
            )
            .unwrap()
            .unwrap();
        let token = CapabilityToken::new(holder, reader, secret).unwrap();
        let authority = LaunchAuthority::from_token(f.dir.clone(), None, &token).unwrap();
        let args = [
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--policy",
            "-",
        ];
        let trunk_policy = format!(
            r#"{{"assignments":[{{"entry_digest":"{digest}","leg_index":0,"activity":"operating"}},{{"entry_digest":"{later_digest}","leg_index":0,"activity":"operating"}}]}}"#
        );
        let (exit, trunk) = f.bound(&authority, &args, Some(&trunk_policy));
        assert_eq!(exit, 0, "{trunk:?}");
        let [usd] = field(field(&trunk, "data"), "units").as_arr().unwrap() else {
            panic!("expected one trunk unit: {trunk:?}");
        };
        assert_eq!(text(usd, "net_change"), "37.00 USD");

        let branch_args = [args.as_slice(), &["--branch", "scenario:prior-cash"]].concat();
        let explicit = format!(
            r#"{{"assignments":[{{"entry_digest":"{digest}","leg_index":0,"activity":"operating"}}]}}"#
        );
        let split = format!(
            r#"{{"splits":[{{"entry_digest":"{digest}","leg_index":0,"reason":"Original receipt","portions":[{{"activity":"operating","amount":"20.00 USD"}},{{"activity":"financing","amount":"5.00 USD"}}]}}]}}"#
        );
        let mut reports = Vec::new();
        for policy in [explicit.as_str(), split.as_str(), rules] {
            let head = book_head(&f.book);
            let (exit, report) = f.bound(&authority, &branch_args, Some(policy));
            assert_eq!(book_head(&f.book).0, head.0 + 1);
            reports.push((exit, report));
        }
        assert!(reports.iter().all(|(exit, _)| *exit == 0), "{reports:?}");
        for ((_, report), (operating, financing)) in reports.iter().zip([
            ("25.00 USD", "0.00 USD"),
            ("20.00 USD", "5.00 USD"),
            ("0.00 USD", "25.00 USD"),
        ]) {
            assert_eq!(
                text(field(report, "coordinate"), "branch"),
                "scenario:prior-cash"
            );
            let [usd] = field(field(report, "data"), "units").as_arr().unwrap() else {
                panic!("expected one scenario unit: {report:?}");
            };
            assert_eq!(text(usd, "net_change"), "25.00 USD");
            assert_eq!(text(field(usd, "operating"), "net"), operating);
            assert_eq!(text(field(usd, "financing"), "net"), financing);
        }

        let indirect_args = [
            branch_args.as_slice(),
            &["--indirect", "--income-period", "FY2026-P03"],
        ]
        .concat();
        let indirect_split = format!(
            r#"{{"cash_policy":"split-financing","adjustments":[],"splits":[{{"entry_digest":"{digest}","leg_index":0,"reason":"Financing receipt","portions":[{{"activity":"financing","amount":"25.00 USD"}}]}}]}}"#
        );
        let head = book_head(&f.book);
        let (exit, indirect) = f.bound(&authority, &indirect_args, Some(&indirect_split));
        assert_eq!(exit, 0, "{indirect:?}");
        assert_eq!(text(&indirect, "event"), "indirect_cash_flow");
        assert_eq!(
            text(field(&indirect, "coordinate"), "branch"),
            "scenario:prior-cash"
        );
        let [usd] = field(field(&indirect, "data"), "units").as_arr().unwrap() else {
            panic!("expected one indirect unit: {indirect:?}");
        };
        assert_eq!(text(usd, "operating_residual"), "0.00 USD");
        assert_eq!(text(usd, "net_change"), "25.00 USD");
        assert_eq!(book_head(&f.book).0, head.0 + 1);

        let named_args = [
            &args[..args.len() - 2],
            &[
                "--policy-name",
                "receipt-policy",
                "--branch",
                "scenario:prior-cash",
            ],
        ]
        .concat();
        let head = book_head(&f.book);
        let (exit, named) = f.bound_events(&authority, &named_args, None);
        assert_eq!(exit, 0, "{named:?}");
        let [selection, report] = named.as_slice() else {
            panic!("expected policy selection and report: {named:?}");
        };
        assert_eq!(text(selection, "event"), "cash_flow_policy_selected");
        assert_eq!(field(field(selection, "data"), "version"), &Json::Int(1));
        assert_eq!(
            text(field(report, "coordinate"), "branch"),
            "scenario:prior-cash"
        );
        let [usd] = field(field(report, "data"), "units").as_arr().unwrap() else {
            panic!("expected one named policy unit: {report:?}");
        };
        assert_eq!(text(usd, "net_change"), "25.00 USD");
        assert_eq!(book_head(&f.book).0, head.0 + 1);
    }

    #[test]
    fn unbranched_draft_writers_refuse_other_scope_caveats_before_observation() {
        let mut f = Fixture::new();
        for scope in ["accounts", "periods", "classes"] {
            let (_, authority) =
                f.scoped_agent(&format!("literal-{scope}"), None, |cap| match scope {
                    "accounts" => cap.for_accounts(&["1000"]).unwrap(),
                    "periods" => cap.for_periods(&["FY2026-P03"]).unwrap(),
                    "classes" => cap.for_classes(&[fa_model::EntryClass::ORIGINAL]).unwrap(),
                    _ => unreachable!(),
                });
            let literal = format!(
                r#"{{"effective_date":"{DATE}","idempotency_key":"literal-scoped","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD"}}]}}"#,
                f.evidence
            );
            let batch =
                format!(r#"{{"idempotency_key":"literal-scoped-batch","intents":[{literal}]}}"#);
            for (argv, input) in [
                (
                    vec!["post", "--draft", "unobserved-draft", "--intent", "-"],
                    &literal,
                ),
                (
                    vec!["batch", "--draft", "unobserved-draft", "--intent", "-"],
                    &batch,
                ),
                (
                    vec!["draft", "plan", "unobserved-draft", "--intent", "-"],
                    &literal,
                ),
            ] {
                let before = book_head(&f.book);
                let (exit, refused) = f.bound(&authority, &argv, Some(input));
                assert_eq!(exit, 7, "{scope} {argv:?}: {refused:?}");
                assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
                assert_eq!(field(&refused, "coordinate"), &Json::Null);
                assert_eq!(book_head(&f.book), before);
            }
        }
    }

    #[test]
    fn post_only_draft_capability_still_refuses_balance_entry_and_document_reads() {
        let mut f = Fixture::new();
        let name = "bounded-source";
        let (cap, authority) = f.agent("bounded-agent", Some(name));
        f.open(&authority, name);
        let first = f.fx_intent("batch-purchase-1");
        let second = f.fx_intent("batch-purchase-2");
        let batch =
            format!(r#"{{"idempotency_key":"confined-batch","intents":[{first},{second}]}}"#);
        let (exit, planned) = f.bound_events(
            &authority,
            &["batch", "--intent", "-", "--draft", name],
            Some(&batch),
        );
        assert_eq!(exit, 0, "{planned:?}");
        assert_eq!(planned.len(), 2);
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        for member in &planned {
            assert_eq!(text(member, "event"), "draft_planned");
            let vid = VId(u128::from_str_radix(text(field(member, "data"), "entry"), 16).unwrap());
            assert!(
                f.book
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(f.book.draft_entries(&cap, name).unwrap().unwrap().len(), 2);
        let (_, other_authority) = f.agent("other-draft-owner", Some("another-draft"));
        f.open(&other_authority, "another-draft");
        let evidence = f.evidence.clone();
        let rate = f.rate.clone();
        for argv in [
            vec!["tb", "--period", "FY2026-P03"],
            vec!["draft", "list"],
            vec!["draft", "show", name],
            vec!["entry", "show", "E:00000000000000000000000000000001"],
            vec!["document", "read", &evidence],
            vec!["document", "read", &rate],
        ] {
            let before = book_head(&f.book);
            let (exit, refused) = f.bound(&authority, &argv, None);
            assert_eq!(exit, 7, "argv={argv:?}: {refused:?}");
            assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
            assert_eq!(field(&refused, "book"), &Json::Null);
            assert_eq!(field(&refused, "coordinate"), &Json::Null);
            assert_eq!(book_head(&f.book), before);
        }
        let reversal = format!(
            r#"{{"class":"Reversal","effective_date":"{DATE}","idempotency_key":"wrong-draft-reversal","reverses":"{}","reason":"WrongAmount"}}"#,
            text(field(&planned[0], "data"), "entry")
        );
        for other in ["another-draft", "not-created"] {
            for intent in [&first, &reversal] {
                let before = book_head(&f.book);
                let (exit, refused) = f.bound(
                    &authority,
                    &["post", "--intent", "-", "--draft", other],
                    Some(intent),
                );
                assert_eq!(exit, 7, "{refused:?}");
                assert!(text(field(&refused, "data"), "message").contains("branch"));
                assert_eq!(field(&refused, "coordinate"), &Json::Null);
                assert_eq!(book_head(&f.book), before);
            }
        }
        let (_, unconfined) = f.agent("unconfined-agent", None);
        let before = book_head(&f.book);
        let (exit, refused) = f.bound(
            &unconfined,
            &["post", "--intent", "-", "--draft", name],
            Some(&first),
        );
        assert_eq!(
            exit, 7,
            "an absent branch grants no source read: {refused:?}"
        );
        assert_eq!(text(field(&refused, "data"), "refusal_id"), "FA-REF-011");
        assert_eq!(field(&refused, "coordinate"), &Json::Null);
        assert_eq!(book_head(&f.book), before);
        let (exit, refused) = f.bound(&authority, &["post", "--intent", "-"], Some(&first));
        assert_eq!(exit, 7, "direct Agent trunk post: {refused:?}");
        assert_eq!(book_head(&f.book), before);
    }
}
