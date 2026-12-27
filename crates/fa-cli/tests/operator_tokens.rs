//! Issued Human authority through the ordinary CLI, with unchanged MCP ceilings.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa::{Book, BookKeys, Entropy};
use fa_cli::authority::LaunchAuthority;
use fa_cli::cli::{Books, Captured, Files, Stdin, preflight_for_daemon, run, run_with_authority};
use fa_cli::json::{self, Json};
use fa_journal::BookSpec;
use fa_model::{Id128, principal_vid};
use fa_money::UnitRegistry;
use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
use fa_time::{DateDay, FiscalCalendar};
use fgdb_types::CommitSeq;

const PERIOD: &str = "FY2026-P03";
const ISSUER: &str = "operator-token-issuer";

#[path = "operator_tokens/classes.rs"]
mod classes;
#[path = "operator_tokens/post_review_approval.rs"]
mod post_review_approval;

fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fa-operator-tokens-{}-{index}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create {}: {error}", dir.display()),
        }
    }
}

fn args(words: &[&str]) -> Vec<String> {
    words
        .iter()
        .copied()
        .chain(["--json"])
        .map(str::to_string)
        .collect()
}

fn event(out: &Captured) -> Json {
    let lines: Vec<_> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{out:?}");
    fa_cli::verbs::registry()
        .unwrap()
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("{error}: {out:?}"));
    json::parse(lines[0]).unwrap()
}

fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .unwrap_or_else(|| panic!("missing {key}: {}", value.render()))
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    field(value, key).as_str().unwrap()
}

fn token(holder: &str, ops: &[Op], seed: u8) -> CapabilityToken {
    let secret = [seed; 32];
    let capability = Capability::new(
        principal_vid(holder),
        Profile::Human,
        ops,
        principal_vid(ISSUER),
    )
    .unwrap()
    .holder_bound(possession_digest(&secret));
    CapabilityToken::new(holder, capability, secret).unwrap()
}

fn requiring_dry_run(token: &CapabilityToken) -> CapabilityToken {
    CapabilityToken::new(
        token.principal(),
        token.capability().clone().with_requires_dry_run(),
        *token.secret(),
    )
    .unwrap()
}

fn book_head(book: &Book) -> CommitSeq {
    book.head(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

struct Fixture {
    dir: PathBuf,
    book: Book,
    issuer: Capability,
}

impl Fixture {
    fn new(seed: u8) -> Self {
        let units = UnitRegistry::embedded().unwrap();
        let mut book = Book::create_memory(
            BookKeys::for_development(seed),
            BookSpec {
                book_id: Id128([seed; 16]),
                name: "Issued Human operators".into(),
                base_unit: units.lookup("USD").unwrap(),
                calendar: FiscalCalendar::monthly("operator-tokens", 1, 1).unwrap(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            },
            Entropy::deterministic(u64::from(seed)),
        )
        .unwrap();
        let schema = Capability::embedded(principal_vid(ISSUER), &["schema_change"]).unwrap();
        book.create_periods(2026, schema.holder(), &schema)
            .unwrap()
            .unwrap();
        let mut fixture = Self {
            dir: directory(),
            book,
            issuer: Capability::embedded(
                principal_vid(ISSUER),
                &[
                    "issue_capability",
                    "read",
                    "post",
                    "close",
                    "reopen",
                    "approve",
                    "witness",
                    "hold",
                ],
            )
            .unwrap(),
        };
        fixture.owner(&["period", "open", PERIOD]);
        fixture
    }

    fn owner(&mut self, words: &[&str]) -> Json {
        let (exit, out) = run(
            &args(words),
            Books::Held {
                book: &mut self.book,
                dir: self.dir.join("book"),
            },
            Files {
                cwd: Some(self.dir.clone()),
                stdin: Stdin::Missing,
            },
            true,
        );
        assert_eq!(exit, 0, "owner {words:?}: {out:?}");
        event(&out)
    }

    /// Make and register `principal`'s signing key in the held book, which
    /// publishes one control entry, and return the key file.
    fn signing_key(&mut self, principal: &str) -> String {
        let key = self.dir.join(format!("{principal}.signing-key"));
        let key = key.to_str().unwrap().to_owned();
        self.owner(&["principal", "key", "new", "--out", &key]);
        self.owner(&[
            "principal",
            "key",
            "add",
            "--sign-key",
            &key,
            "--as",
            principal,
        ]);
        key
    }

    fn issue(&mut self, token: &CapabilityToken) -> LaunchAuthority {
        let key = format!("issue-{}-{}", token.principal(), book_head(&self.book).0);
        self.book
            .issue_capability(
                self.issuer.clone(),
                token.capability().clone(),
                DateDay::parse("2026-03-15").unwrap(),
                key.as_bytes(),
                "operator-token test issuance",
            )
            .unwrap()
            .unwrap();
        self.authority(token)
    }

    fn authority(&self, token: &CapabilityToken) -> LaunchAuthority {
        LaunchAuthority::from_operator_token(self.dir.join("book"), None, token)
            .unwrap()
            .with_files(Some(self.dir.clone()))
            .unwrap()
    }

    fn run(
        &mut self,
        authority: &LaunchAuthority,
        words: &[&str],
        input: Option<&str>,
    ) -> (u8, Json) {
        let (exit, out) = run_with_authority(
            &args(words),
            Books::Held {
                book: &mut self.book,
                dir: self.dir.join("book"),
            },
            Files {
                cwd: None,
                stdin: input.map_or(Stdin::Missing, |value| {
                    Stdin::Forwarded(value.as_bytes().to_vec())
                }),
            },
            authority,
            true,
        );
        let event = event(&out);
        assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
        (exit, event)
    }

    fn ok(&mut self, authority: &LaunchAuthority, words: &[&str], input: Option<&str>) -> Json {
        let (exit, event) = self.run(authority, words, input);
        assert_eq!(exit, 0, "{words:?}: {}", event.render());
        event
    }

    fn refused(&mut self, authority: &LaunchAuthority, words: &[&str], code: &str) -> Json {
        let before = book_head(&self.book);
        let (exit, event) = self.run(authority, words, None);
        assert_eq!(exit, 7, "{words:?}: {}", event.render());
        assert_eq!(text(&event, "refusal_id"), code, "{}", event.render());
        assert_eq!(book_head(&self.book), before);
        event
    }
}

fn operator_action(event: &Json, book: &Path) {
    let actions = field(event, "next_actions").as_arr().unwrap();
    let action = actions
        .last()
        .expect("an operator can commit the reviewed plan");
    let command = action.get("command").and_then(Json::as_str).unwrap();
    assert!(
        command.starts_with("fa --token '<same-token-file>' "),
        "{command}"
    );
    assert!(command.contains(&book.display().to_string()), "{command}");
    assert!(
        !command.contains("--as") && !command.contains("--grant"),
        "{command}"
    );
    assert!(!command.contains("fa_post_commit_plan"), "{command}");
    assert!(
        action
            .get("why")
            .and_then(Json::as_str)
            .unwrap()
            .contains("original token file")
    );
}

#[test]
fn a_requires_dry_run_token_cannot_close_a_period_without_a_supported_rehearsal() {
    let mut f = Fixture::new(0xb5);
    let ordinary = token("rehearsed-controller", &[Op::Read, Op::Close], 30);
    let restricted = f.issue(&requiring_dry_run(&ordinary));
    let unflagged = f.issue(&ordinary);
    let words = ["period", "close", PERIOD, "--reason", "Scheduled", "--yes"];
    let refused = f.refused(&restricted, &words, "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    assert_eq!(text(&f.ok(&unflagged, &words, None), "to"), "Closed");
}

#[test]
fn a_requires_dry_run_controller_can_prepare_but_cannot_publish_a_close_task() {
    let mut f = Fixture::new(0xbd);
    let started = f.owner(&[
        "close",
        "start",
        "--run",
        "review-close",
        "--period",
        PERIOD,
        "--tasks",
        r#"[{"id":"finish","transition":"soft-close"}]"#,
    ]);
    let controller = token(
        "rehearsed-close-planner",
        &[Op::Read, Op::Close, Op::Approve],
        39,
    );
    let restricted = f.issue(&requiring_dry_run(&controller));
    let publisher = f.issue(&controller);
    let preflight = |f: &mut Fixture, authority: &LaunchAuthority, words: &[&str]| {
        preflight_for_daemon(
            &args(words),
            &mut f.book,
            f.dir.join("book"),
            Some(f.dir.clone()),
            None,
            Some(authority),
        )
    };
    let before = book_head(&f.book);
    let preview = [
        "close",
        "step",
        "--run",
        "review-close",
        "--task",
        "finish",
        "--key",
        "review-close-finish",
        "--reason",
        "Scheduled",
        "--dry-run",
    ];
    assert_eq!(preflight(&mut f, &restricted, &preview), Ok(false));
    assert_eq!(book_head(&f.book), before);
    let plan = f.ok(&restricted, &preview, None);
    assert_eq!(text(&plan, "event"), "close_task_planned");
    assert_eq!(text(&plan, "period"), PERIOD);
    assert_eq!(text(&plan, "from"), "Open");
    assert_eq!(text(&plan, "to"), "SoftClosed");
    let after = book_head(&f.book);
    assert_eq!(after.0, before.0 + 1);
    let access = f.owner(&["access", "log", "--since", &before.0.to_string()]);
    assert_eq!(field(&access, "count"), &Json::Int(1));

    let step = [
        "close",
        "step",
        "--run",
        "review-close",
        "--task",
        "finish",
        "--plan",
        "-",
        "--yes",
    ];
    for command in [
        &step[..],
        &["close", "run", "--run", "review-close", "--yes"][..],
    ] {
        let (exit, out) = preflight(&mut f, &restricted, command)
            .expect_err("a refused close must not request a command tick");
        assert_eq!(exit, 7, "{out:?}");
        let refusal = event(&out);
        assert_eq!(text(&refusal, "refusal_id"), "FA-REF-011");
        assert!(text(&refusal, "message").contains("requires_dry_run"));
        assert_eq!(preflight(&mut f, &publisher, command), Ok(true));
        assert_eq!(book_head(&f.book), after);
    }
    let (exit, refused) = f.run(&restricted, &step, Some(text(&plan, "bytes")));
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    let status = f.owner(&["close", "status", "--run", "review-close"]);
    assert_eq!(field(&status, "run"), field(&started, "run"));
    assert_eq!(book_head(&f.book), after);
}

fn assert_malformed_close_refusals(
    f: &mut Fixture,
    controller: &LaunchAuthority,
    base: &[&str],
    cases: &[(&[&str], &str)],
) {
    let before = book_head(&f.book);
    for &(flags, message) in cases {
        let words = [base, flags].concat();
        let (exit, captured) = preflight_for_daemon(
            &args(&words),
            &mut f.book,
            f.dir.join("book"),
            Some(f.dir.clone()),
            None,
            Some(controller),
        )
        .expect_err("malformed close must fail before the daemon can request a tick");
        let preflight = event(&captured);
        assert_eq!(exit, 2, "{}", preflight.render());
        assert!(text(&preflight, "message").contains(message));
        let (direct_exit, direct) = f.run(controller, &words, None);
        assert_eq!(direct_exit, exit, "{}", direct.render());
        assert_eq!(text(&direct, "message"), text(&preflight, "message"));
        assert_eq!(book_head(&f.book), before);
    }
}

#[test]
fn malformed_close_step_refuses_before_a_daemon_tick() {
    let mut f = Fixture::new(0xcb);
    let controller = f.issue(&token(
        "close-argument-controller",
        &[Op::Read, Op::Close, Op::Approve],
        43,
    ));
    let base = [
        "close",
        "step",
        "--run",
        "review-close",
        "--task",
        "finish",
        "--yes",
    ];
    let cases = [
        (
            &["--dry-run", "--plan", "-"][..],
            "preview cannot consume a plan",
        ),
        (
            &["--dry-run", "--approval", "01"][..],
            "preview cannot consume a plan",
        ),
        (
            &["--plan", "-", "--key", "changed"][..],
            "plan already binds its key",
        ),
        (
            &["--approval", "01"][..],
            "draft and verification tasks accept no extra approval references",
        ),
        (
            &["unexpected"][..],
            "close needs one subcommand and named options",
        ),
        (
            &["--plan", "-", "--approval", "invalid"][..],
            "is not a 32-hex vid",
        ),
        (&["--rehearsal", "C:invalid"][..], "is not a 64-hex digest"),
        (
            &["--rate-binding", "invalid"][..],
            "--rate-binding is not a flag of `fa close step`",
        ),
    ];
    assert_malformed_close_refusals(&mut f, &controller, &base, &cases);
}

#[test]
fn malformed_close_run_refuses_before_a_daemon_tick() {
    let mut f = Fixture::new(0xcc);
    let controller = f.issue(&token(
        "close-run-argument-controller",
        &[Op::Read, Op::Close, Op::Approve],
        44,
    ));
    let base = ["close", "run", "--run", "review-close", "--yes"];
    let cases = [
        (
            &["unexpected"][..],
            "close needs one subcommand and named options",
        ),
        (
            &["--task", "finish"][..],
            "a period task selection needs --key and --reason, or --plan",
        ),
        (
            &["--task", "finish", "--key", "close-finish"][..],
            "--reason is required",
        ),
        (
            &["--task", "finish", "--plan", "-", "--approval", "invalid"][..],
            "is not a 32-hex vid",
        ),
        (&["--rehearsal", "C:invalid"][..], "is not a 64-hex digest"),
        (
            &["--rate-binding", "invalid"][..],
            "--rate-binding is not a flag of `fa close run`",
        ),
    ];
    assert_malformed_close_refusals(
        &mut f,
        &controller,
        &["close", "run", "--yes"],
        &[(&[], "--run is required")],
    );
    assert_malformed_close_refusals(&mut f, &controller, &base, &cases);
}

#[test]
fn a_requires_dry_run_token_cannot_place_a_legal_hold_without_a_supported_rehearsal() {
    let mut f = Fixture::new(0xb6);
    std::fs::write(
        f.dir.join("order.txt"),
        "Court order preserving source evidence",
    )
    .unwrap();
    let order = f.owner(&[
        "document",
        "add",
        "order.txt",
        "--kind",
        "CourtOrder",
        "--grade",
        "HumanUpload",
    ]);
    let document = text(&order, "oid").to_string();
    let ordinary = token("rehearsed-investigator", &[Op::Hold], 31);
    let restricted = f.issue(&requiring_dry_run(&ordinary));
    let unflagged = f.issue(&ordinary);
    let words = [
        "document",
        "hold",
        "place",
        "--authority",
        &document,
        "--subject",
        &document,
    ];
    let refused = f.refused(&restricted, &words, "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    let placed = f.ok(&unflagged, &words, None);
    assert_eq!(text(&placed, "event"), "legal_hold_placed");
}

#[test]
fn a_requires_dry_run_token_cannot_record_an_approval_without_a_supported_rehearsal() {
    let mut f = Fixture::new(0xb7);
    let ordinary = token("rehearsed-reviewer", &[Op::Approve], 32);
    let restricted = f.issue(&requiring_dry_run(&ordinary));
    let unflagged = f.issue(&ordinary);
    let key = f.signing_key("rehearsed-reviewer");
    let words = [
        "approve",
        "--proposal",
        &"12".repeat(32),
        "--sign-key",
        &key,
    ];
    let refused = f.refused(&restricted, &words, "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    assert_eq!(text(&f.ok(&unflagged, &words, None), "event"), "approved");
}

#[test]
fn a_requires_dry_run_token_cannot_issue_a_capability_without_a_supported_rehearsal() {
    let mut f = Fixture::new(0xb8);
    let ordinary = token("rehearsed-issuer", &[Op::Read, Op::IssueCapability], 33);
    let restricted = requiring_dry_run(&ordinary);
    f.issue(&restricted);
    f.issue(&ordinary);
    let child = Capability::new(
        principal_vid("child-auditor"),
        Profile::Human,
        &[Op::Read],
        ordinary.capability().holder(),
    )
    .unwrap()
    .with_requires_dry_run()
    .holder_bound(possession_digest(&[34; 32]));
    let before = book_head(&f.book);
    let refused = f
        .book
        .issue_capability(
            restricted.capability().clone(),
            child.clone(),
            DateDay::parse("2026-03-15").unwrap(),
            b"requires-rehearsal-child",
            "reviewed delegation",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-011", 7));
    assert!(refused.message.contains("requires_dry_run"));
    assert_eq!(book_head(&f.book), before);
    f.book
        .issue_capability(
            ordinary.capability().clone(),
            child,
            DateDay::parse("2026-03-15").unwrap(),
            b"requires-rehearsal-child",
            "reviewed delegation",
        )
        .unwrap()
        .unwrap();
    assert!(book_head(&f.book) > before);
}

#[test]
fn a_requires_dry_run_token_cannot_publish_an_unrehearsed_document_upload() {
    let mut f = Fixture::new(0xba);
    std::fs::write(
        f.dir.join("receipt.txt"),
        "Evidence to be admitted before publication",
    )
    .unwrap();
    let ordinary = token("rehearsed-uploader", &[Op::Post], 36);
    let restricted = f.issue(&requiring_dry_run(&ordinary));
    let unflagged = f.issue(&ordinary);
    let words = ["document", "add", "receipt.txt", "--kind", "Receipt"];
    let refused = f.refused(&restricted, &words, "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    assert_eq!(text(&f.ok(&unflagged, &words, None), "event"), "document");
}

#[test]
fn a_requires_dry_run_token_can_plan_and_commit_an_allocation_with_its_driver() {
    let mut f = Fixture::new(0xca);
    std::fs::write(f.dir.join("chart.json"), r#"{"accounts":[{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"6100","name":"Allocated rent","type":"Expense","unit":"USD"}]}"#).unwrap();
    f.owner(&["chart", "import", "chart.json"]);
    let authority = f.issue(&requiring_dry_run(&token(
        "allocation-preparer",
        &[Op::Read, Op::Post],
        42,
    )));
    let intent = r#"{"source":"6000","source_side":"credit","total":"1.00 USD","effective_date":"2026-03-20","idempotency_key":"bound-allocation","targets":[{"account":"6100","weight":1}]}"#;
    let review = f.ok(
        &authority,
        &["allocate", "--intent", "-", "--review-only"],
        Some(intent),
    );
    let bytes = text(&review, "bytes");
    let digest = text(&review, "review_digest");
    let key = f.signing_key("controller");
    let approval = f.owner(&[
        "allocate",
        "approve",
        "--review",
        bytes,
        "--digest",
        digest,
        "--as",
        "controller",
        "--sign-key",
        &key,
    ]);
    let before = book_head(&f.book);
    let plan = f.ok(
        &authority,
        &[
            "allocate",
            "--review",
            "-",
            "--digest",
            digest,
            "--approval",
            text(&approval, "approval_vid"),
            "--dry-run",
        ],
        Some(bytes),
    );
    let planned = book_head(&f.book);
    assert_eq!(
        planned.0,
        before.0 + 1,
        "only the access receipt was published"
    );
    let driver = text(&review, "driver_document_oid");
    let inventory = f.owner(&["document", "list", "--kind", "Workpaper"]);
    assert!(field(&inventory, "documents").as_arr().unwrap().is_empty());
    let commit = ["commit", "--plan", "-"];
    let committed = f.ok(&authority, &commit, Some(text(&plan, "bytes")));
    assert_eq!(text(&committed, "event"), "plan_committed");
    let recorded = book_head(&f.book);
    assert_eq!(recorded.0, planned.0 + 1);
    let custody = f.owner(&["document", "custody", driver]);
    let receipts = field(&custody, "events").as_arr().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        field(&receipts[0], "recorded_at"),
        &Json::Int(i128::from(recorded.0))
    );
    f.ok(&authority, &commit, Some(text(&plan, "bytes")));
    assert_eq!(book_head(&f.book), recorded);
}

#[test]
fn required_rehearsal_refuses_draft_and_scenario_publications() {
    for (seed, verb, open, opened, discarded) in [
        (0xbc, "draft", "new", "draft_opened", "draft_discarded"),
        (
            0xbd,
            "scenario",
            "fork",
            "scenario_forked",
            "scenario_discarded",
        ),
    ] {
        let mut f = Fixture::new(seed);
        let ordinary = token("rehearsed-draft-owner", &[Op::Read, Op::Post], 37);
        let restricted = f.issue(&requiring_dry_run(&ordinary));
        let unflagged = f.issue(&ordinary);
        let words = [verb, open, "reviewed-work"];
        let refused = f.refused(&restricted, &words, "FA-REF-011");
        assert!(text(&refused, "message").contains("requires_dry_run"));
        assert_eq!(text(&f.ok(&unflagged, &words, None), "event"), opened);
        let words = [verb, "discard", "reviewed-work"];
        let refused = f.refused(&restricted, &words, "FA-REF-011");
        assert!(text(&refused, "message").contains("requires_dry_run"));
        assert_eq!(text(&f.ok(&unflagged, &words, None), "event"), discarded);
    }
}

#[test]
fn required_rehearsal_refuses_native_certificate_and_report_artifact_retention() {
    for artifact in [false, true] {
        let mut f = Fixture::new(if artifact { 0xbf } else { 0xbe });
        let ordinary = Capability::embedded(principal_vid(ISSUER), &["read", "produce"]).unwrap();
        let certified = f
            .book
            .certify_trial_balance(
                &ordinary,
                fa::TrialBalanceSelection::Periods(vec![PERIOD.to_string()]),
                None,
            )
            .unwrap()
            .unwrap();
        let certificate = certified.certificate;
        let restricted = ordinary.clone().with_requires_dry_run();
        let report = fa::ReportArtifact::try_from(&certificate).unwrap();
        let bytes = report.canonical_bytes().unwrap();
        let before = book_head(&f.book);
        let refused = if artifact {
            f.book.retain_report_artifact(
                restricted.holder(),
                &restricted,
                &bytes,
                Some(report.digest()),
            )
        } else {
            f.book
                .retain_certificate(restricted.holder(), &restricted, &certificate)
        }
        .unwrap()
        .unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-011", 7));
        assert!(refused.message.contains("requires_dry_run"));
        assert_eq!(book_head(&f.book), before);
        if artifact {
            f.book
                .retain_report_artifact(ordinary.holder(), &ordinary, &bytes, Some(report.digest()))
                .unwrap()
                .unwrap();
        } else {
            f.book
                .retain_certificate(ordinary.holder(), &ordinary, &certificate)
                .unwrap()
                .unwrap();
        }
        assert_eq!(book_head(&f.book).0, before.0 + 1);
    }
}

#[test]
fn a_requires_dry_run_capability_still_produces_a_read_only_proof_bundle() {
    let mut f = Fixture::new(0xbb);
    let ordinary = Capability::embedded(
        principal_vid(ISSUER),
        &["read", "produce", "witness", "privileged"],
    )
    .unwrap();
    let checkpoint = f
        .book
        .checkpoint(ordinary.holder(), &ordinary)
        .unwrap()
        .unwrap();
    let before = book_head(&f.book);
    let restricted = ordinary.with_requires_dry_run();
    let produced = f
        .book
        .produce_bundle(
            restricted.holder(),
            &restricted,
            Some(checkpoint.checkpoint.checkpoint.body.state_oid),
            &fa::BundleRequest {
                scope: fa::BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: true,
            },
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!produced.bundle.bytes.is_empty());
    let verified = fa_verify::verify_bundle(
        &produced.bundle.bytes,
        &[f.book.checkpoint_public_key()],
        Some(&produced.receipt),
    )
    .unwrap();
    assert_eq!(verified.digest, produced.bundle.digest);
    assert_eq!(book_head(&f.book), before);
}

#[test]
fn a_requires_dry_run_token_still_reads_and_commits_its_verified_posting_plan() {
    let mut f = Fixture::new(0xb9);
    std::fs::write(f.dir.join("chart.json"), r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#).unwrap();
    f.owner(&["chart", "import", "chart.json"]);
    std::fs::write(
        f.dir.join("receipt.txt"),
        "Source for an exactly rehearsed posting",
    )
    .unwrap();
    let document = f.owner(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(&document, "oid").to_string();
    let authority = f.issue(&requiring_dry_run(&token(
        "rehearsed-preparer",
        &[Op::Read, Op::Post],
        35,
    )));
    f.ok(&authority, &["chart", "list"], None);
    let intent = r#"{"effective_date":"2026-03-15","idempotency_key":"rehearsed-post","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"4000","amount":"5.00 USD"}]}"#;
    let words = ["post", "--intent", "-", "--evidence", &evidence];
    let before = book_head(&f.book);
    let (exit, refused) = f.run(&authority, &words, Some(intent));
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011");
    assert!(text(&refused, "message").contains("requires_dry_run"));
    assert_eq!(book_head(&f.book), before);
    let plan = f.ok(
        &authority,
        &[
            "post",
            "--intent",
            "-",
            "--evidence",
            &evidence,
            "--dry-run",
        ],
        Some(intent),
    );
    let committed = f.ok(
        &authority,
        &["commit", "--plan", "-"],
        Some(text(&plan, "bytes")),
    );
    assert_eq!(text(&committed, "event"), "plan_committed");
    let recorded = book_head(&f.book);
    f.ok(
        &authority,
        &["commit", "--plan", "-"],
        Some(text(&plan, "bytes")),
    );
    assert_eq!(book_head(&f.book), recorded);

    // A `requires_dry_run` token also commits its own verified batch plan,
    // while an Agent token attempting `commit --plan` on that batch plan is
    // refused before stamping `book` or `coordinate`. Issue the agent token
    // before rehearsing so its issuance does not advance the book frontier
    // between `batch_plan` and `commit --plan`.
    let agent_cap = Capability::new(
        principal_vid("batch-agent"),
        Profile::Agent,
        &[Op::Post],
        principal_vid(ISSUER),
    )
    .unwrap()
    .holder_bound(possession_digest(&[0x39; 32]));
    let agent_tok = CapabilityToken::new("batch-agent", agent_cap, [0x39; 32]).unwrap();
    let agent_auth = f.issue(&agent_tok);
    let batch_intent = format!(
        r#"{{"idempotency_key":"rehearsed-batch","intents":[{{"effective_date":"2026-03-15","idempotency_key":"rehearsed-batch-1","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"3.00 USD"}},{{"side":"credit","account":"4000","amount":"3.00 USD"}}]}},{{"effective_date":"2026-03-16","idempotency_key":"rehearsed-batch-2","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"4.00 USD"}},{{"side":"credit","account":"4000","amount":"4.00 USD"}}]}}]}}"#
    );
    let batch_plan = f.ok(
        &authority,
        &["post", "--intent", "-", "--dry-run"],
        Some(&batch_intent),
    );
    assert_eq!(text(&batch_plan, "event"), "batch_plan");
    let batch_bytes = text(&batch_plan, "bytes").to_string();
    // Plan delivery under a bound token records its AccessEvent before
    // capturing the batch snapshot; the refused Agent commit must not
    // advance the book beyond that snapshot.
    let after_plan = book_head(&f.book);
    let (agent_exit, agent_refused) =
        f.run(&agent_auth, &["commit", "--plan", "-"], Some(&batch_bytes));
    assert_eq!(agent_exit, 7, "{}", agent_refused.render());
    assert_eq!(text(&agent_refused, "refusal_id"), "FA-REF-013");
    assert_eq!(agent_refused.get("book"), Some(&Json::Null));
    assert_eq!(agent_refused.get("coordinate"), Some(&Json::Null));
    assert_eq!(book_head(&f.book), after_plan);

    let batch_committed = f.ok(&authority, &["commit", "--plan", "-"], Some(&batch_bytes));
    assert_eq!(text(&batch_committed, "event"), "batch_plan_committed");
    let after_batch = book_head(&f.book);
    assert!(after_batch > after_plan);
    f.ok(&authority, &["commit", "--plan", "-"], Some(&batch_bytes));
    assert_eq!(book_head(&f.book), after_batch);

    // Nonpublishing `statement define` preview also remains admissible under
    // `requires_dry_run` (matching `statement_definition::admit_definition`).
    let rule_tok = requiring_dry_run(&token("rehearsed-statement-planner", &[Op::RuleChange], 38));
    let rule_issuer =
        Capability::embedded(principal_vid(ISSUER), &["issue_capability", "rule_change"]).unwrap();
    f.book
        .issue_capability(
            rule_issuer,
            rule_tok.capability().clone(),
            DateDay::parse("2026-03-15").unwrap(),
            b"issue-rehearsed-statement-planner",
            "operator-token rule-preview issuance",
        )
        .unwrap()
        .unwrap();
    let rule_preview = f.authority(&rule_tok);
    let tpl = f.owner(&["statement", "template", "--definition", "balance-sheet"]);
    let layout_src = text(&tpl, "source").replacen(
        "name = \"balance-sheet\"",
        "name = \"rehearsed-custom-bs\"",
        1,
    );
    assert!(layout_src.contains("name = \"rehearsed-custom-bs\""));
    let before_define = book_head(&f.book);
    let defined = f.ok(
        &rule_preview,
        &[
            "statement",
            "define",
            "--file",
            "-",
            "--from",
            "2026-01-01",
            "--key",
            "rehearsed-stmt-def",
        ],
        Some(&layout_src),
    );
    assert_eq!(text(&defined, "event"), "statement_definition_plan");
    assert_eq!(book_head(&f.book), before_define);
}

#[test]
fn human_tokens_close_and_approve_exact_plans_without_inheriting_rights() {
    let mut f = Fixture::new(0xb1);
    let controller = f.issue(&token("controller", &[Op::Read, Op::Close, Op::Approve], 1));
    let reviewer = f.issue(&token("reviewer", &[Op::Approve], 2));
    let witness = f.issue(&token("witness", &[Op::Witness], 3));
    let refused = f.refused(
        &controller,
        &["period", "close", PERIOD, "--reason", "Scheduled"],
        "FA-REF-007",
    );
    let rerun = field(&refused, "refusal")
        .get("fix")
        .unwrap()
        .get("rerun_with")
        .unwrap();
    assert_eq!(rerun, &Json::Arr(vec![Json::Str("--yes".into())]));
    let closed = f.ok(
        &controller,
        &["period", "close", PERIOD, "--reason", "Scheduled", "--yes"],
        None,
    );
    assert_eq!(text(&closed, "to"), "Closed");
    assert_eq!(
        field(&closed, "authority")
            .get("profile")
            .and_then(Json::as_str),
        Some("Human")
    );

    let plan = f.ok(
        &controller,
        &[
            "period",
            "lock",
            PERIOD,
            "--reason",
            "AuditComplete",
            "--dry-run",
        ],
        None,
    );
    operator_action(&plan, &f.dir.join("book"));
    let bytes = text(&plan, "bytes").to_string();
    let digest = text(&plan, "proposal_digest").to_string();
    let before = book_head(&f.book);
    let (exit, missing) = f.run(
        &controller,
        &["period", "lock", PERIOD, "--plan", "-"],
        Some(&bytes),
    );
    assert_eq!(exit, 7, "{}", missing.render());
    assert_eq!(text(&missing, "refusal_id"), "FA-REF-012");
    assert_eq!(book_head(&f.book), before);

    let controller_key = f.signing_key("controller");
    let self_approval = f.ok(
        &controller,
        &[
            "approve",
            "--proposal",
            &digest,
            "--sign-key",
            &controller_key,
        ],
        None,
    );
    let before = book_head(&f.book);
    let (exit, refused) = f.run(
        &controller,
        &[
            "period",
            "lock",
            PERIOD,
            "--plan",
            "-",
            "--approval",
            text(&self_approval, "approval_vid"),
        ],
        Some(&bytes),
    );
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-008");
    assert_eq!(book_head(&f.book), before);
    let reviewer_key = f.signing_key("reviewer");
    let approval = f.ok(
        &reviewer,
        &[
            "approve",
            "--proposal",
            &digest,
            "--sign-key",
            &reviewer_key,
        ],
        None,
    );
    let locked = f.ok(
        &controller,
        &[
            "period",
            "lock",
            PERIOD,
            "--plan",
            "-",
            "--approval",
            text(&approval, "approval_vid"),
        ],
        Some(&bytes),
    );
    assert_eq!(text(&locked, "to"), "Locked");
    f.ok(&witness, &["checkpoint", "create"], None);
    f.refused(&witness, &["period", "soft-close", PERIOD], "FA-REF-011");
    f.refused(&controller, &["checkpoint", "create"], "FA-REF-011");
    f.refused(
        &controller,
        &[
            "period",
            "reopen",
            PERIOD,
            "--reason",
            "LateTransactions",
            "--yes",
        ],
        "FA-REF-011",
    );
}

#[test]
fn schema_only_human_tokens_record_account_controls_without_inheriting_other_rights() {
    let mut f = Fixture::new(0xb6);
    let witness = f.issue(&token("schema-test-witness", &[Op::Witness], 31));
    f.issuer = Capability::embedded(
        principal_vid(ISSUER),
        &["issue_capability", "schema_change"],
    )
    .unwrap();
    let schema_token = token("schema-manager", &[Op::SchemaChange], 32);
    assert!(LaunchAuthority::from_token(f.dir.join("book"), None, &schema_token).is_err());
    let schema = f.issue(&schema_token);
    assert!(schema.can_confirm());
    assert_eq!(schema.capability(), schema_token.capability());
    let never = f.authority(&token("unissued-schema", &[Op::SchemaChange], 33));
    let open = [
        "chart",
        "open",
        "-",
        "--opened",
        "2026-03-01",
        "--key",
        "human-schema-open",
    ];
    let account = r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#;

    // Correct posture supplies neither a missing operation nor issuance.
    f.refused(&witness, &open, "FA-REF-011");
    let before = book_head(&f.book);
    let (exit, refused) = f.run(&never, &open, Some(account));
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-156");
    assert_eq!(book_head(&f.book), before);
    let read_cap = Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert!(f.book.accounts(&read_cap).unwrap().unwrap().is_empty());

    let before = book_head(&f.book);
    let opened = f.ok(&schema, &open, Some(account));
    assert_eq!(text(&opened, "action"), "open");
    assert_eq!(text(&opened, "code"), "6100");
    assert_eq!(field(&opened, "already_recorded"), &Json::Bool(false));
    assert!(book_head(&f.book) > before);
    let accounts = f.book.accounts(&read_cap).unwrap().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].code, "6100");

    let head = book_head(&f.book);
    let retry = f.ok(&schema, &open, Some(account));
    assert_eq!(field(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        field(&retry, "control_entry"),
        field(&opened, "control_entry")
    );
    assert_eq!(book_head(&f.book), head);

    let closed = f.ok(
        &schema,
        &["chart", "close", "6100", "--on", "2026-03-20"],
        None,
    );
    assert_eq!(text(&closed, "action"), "close");
    assert_eq!(text(&closed, "code"), "6100");
    assert_ne!(
        field(&closed, "control_entry"),
        field(&opened, "control_entry")
    );
    f.refused(&schema, &["checkpoint", "create"], "FA-REF-011");
}

#[test]
fn operator_preflight_keeps_issuance_expiry_revocation_and_scope_admission() {
    let mut f = Fixture::new(0xb2);
    let valid_token = token("valid-witness", &[Op::Witness], 10);
    let expires_at = CommitSeq(book_head(&f.book).0 + 1_000);
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let valid_token = CapabilityToken::new(
        valid_token.principal(),
        valid_token
            .capability()
            .clone()
            .expiring_at(expires_at)
            .with_ceiling(usd, 50_000)
            .unwrap(),
        [10; 32],
    )
    .unwrap();
    let valid = f.issue(&valid_token);
    let discovery = f.ok(&valid, &["capabilities"], None);
    let binding = field(&discovery, "capability").get("binding").unwrap();
    assert_eq!(
        binding.get("expires_at"),
        Some(&Json::Int(i128::from(expires_at.0)))
    );
    assert_eq!(
        binding.get("ceilings"),
        Some(&Json::Arr(vec![Json::Str(format!(
            "unit_id={}, max_mantissa=50000",
            usd.0
        ))]))
    );
    assert_eq!(
        binding.get("posture").and_then(Json::as_str),
        Some("issued-token")
    );
    let never = f.authority(&token("never-issued", &[Op::Witness], 11));
    let expiring = token("expired-witness", &[Op::Witness], 12);
    let expiring = CapabilityToken::new(
        expiring.principal(),
        expiring
            .capability()
            .clone()
            .expiring_at(CommitSeq(book_head(&f.book).0 + 1)),
        [12; 32],
    )
    .unwrap();
    let expired = f.issue(&expiring);
    let revoked_token = token("revoked-witness", &[Op::Witness], 13);
    let revoked = f.issue(&revoked_token);
    f.book
        .revoke_capability(
            f.issuer.clone(),
            revoked_token.capability().commitment().unwrap(),
            DateDay::parse("2026-03-15").unwrap(),
            b"revoke-operator-witness",
            "operator-token test revocation",
        )
        .unwrap()
        .unwrap();
    let scoped_token = token("scoped-witness", &[Op::Witness], 14);
    let scoped_token = CapabilityToken::new(
        scoped_token.principal(),
        scoped_token
            .capability()
            .clone()
            .for_periods(&[PERIOD])
            .unwrap(),
        [14; 32],
    )
    .unwrap();
    let scoped = f.issue(&scoped_token);
    let mut other = Fixture::new(0xb3);
    let foreign_token = token("foreign-witness", &[Op::Witness], 15);
    other.issue(&foreign_token);
    let foreign = f.authority(&foreign_token);
    let close_only = f.issue(&token("close-only", &[Op::Close], 16));

    let before = book_head(&f.book);
    assert_eq!(
        preflight_for_daemon(
            &args(&["checkpoint", "create"]),
            &mut f.book,
            f.dir.join("book"),
            Some(f.dir.clone()),
            None,
            Some(&valid),
        ),
        Ok(true)
    );
    assert_eq!(book_head(&f.book), before);
    for (authority, code) in [
        (&never, "FA-REF-156"),
        (&expired, "FA-REF-014"),
        (&revoked, "FA-REF-023"),
        (&foreign, "FA-REF-156"),
        (&scoped, "FA-REF-011"),
        (&close_only, "FA-REF-011"),
    ] {
        let before = book_head(&f.book);
        let (exit, out) = preflight_for_daemon(
            &args(&["checkpoint", "create"]),
            &mut f.book,
            f.dir.join("book"),
            Some(f.dir.clone()),
            None,
            Some(authority),
        )
        .expect_err("inadmissible authority cannot request a fresh command tick");
        assert_eq!(exit, 7, "{out:?}");
        assert_eq!(text(&event(&out), "refusal_id"), code, "{out:?}");
        assert_eq!(book_head(&f.book), before);
        f.refused(authority, &["checkpoint", "create"], code);
    }
}

#[test]
fn operator_confirmation_preserves_identity_paths_and_exact_void_plan_capability() {
    let mut f = Fixture::new(0xb4);
    std::fs::write(f.dir.join("chart.json"), r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#).unwrap();
    f.owner(&["chart", "import", "chart.json"]);
    std::fs::write(f.dir.join("receipt.txt"), "Evidence for held amount").unwrap();
    let document = f.owner(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(&document, "oid").to_string();
    let operator = f.issue(&token("operator-a", &[Op::Read, Op::Post, Op::Witness], 20));
    // Another issued secret for the same principal still has a distinct
    // capability commitment and cannot replay the original token's plan.
    let other = f.issue(&token("operator-a", &[Op::Read, Op::Post, Op::Witness], 21));
    let preparer = f.issue(&token("restricted-preparer", &[Op::Read, Op::Post], 22));
    for (flag, value) in [
        ("--as", "other"),
        ("--grant", "close"),
        ("--book", "/other"),
        ("--keys", "/other"),
        ("--via", "direct"),
        ("--token", "other.token"),
        ("--issuer-token", "other.token"),
    ] {
        let before = book_head(&f.book);
        let (exit, _) = f.run(&operator, &["checkpoint", "create", flag, value], None);
        assert_eq!(exit, 2, "{flag} never overrides bound authority");
        assert_eq!(book_head(&f.book), before);
    }
    for path in ["../escape.plan", "/outside.plan"] {
        let before = book_head(&f.book);
        let (exit, error) = f.run(&operator, &["commit", "--plan", path], None);
        assert_eq!(exit, 2, "{}", error.render());
        assert!(text(&error, "message").contains("outside"));
        assert_eq!(book_head(&f.book), before);
    }
    let (exit, _) = f.run(&preparer, &["commit", "--plan", "-", "--yes"], None);
    assert_eq!(
        exit, 2,
        "a Human Preparer token has no confirmation posture"
    );

    for batch in [false, true] {
        let key = if batch { "batch" } else { "single" };
        let pending = format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"hold-{key}","legs":[{{"side":"debit","account":"1000","amount":"5.00 USD"}},{{"side":"credit","account":"4000","amount":"5.00 USD"}}]}}"#
        );
        let held = f.ok(
            &operator,
            &["reserve", "--intent", "-", "--evidence", &evidence],
            Some(&pending),
        );
        let void = format!(
            r#"{{"class":"Resolution","effective_date":"2026-03-15","idempotency_key":"void-{key}","resolves":"{}","disposition":"voids"}}"#,
            text(&held, "vid")
        );
        let intent = if batch {
            format!(r#"{{"idempotency_key":"release-batch","intents":[{void}]}}"#)
        } else {
            void
        };
        let verb = if batch { "post" } else { "resolve" };
        let before = book_head(&f.book);
        let plan = f.ok(
            &operator,
            &[verb, "--intent", "-", "--dry-run"],
            Some(&intent),
        );
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let access = f.book.access_log(&read_cap, before).unwrap().unwrap();
        assert_eq!(access.len(), 1);
        assert_eq!(access[0].record.command, verb);
        assert_eq!(access[0].record.principal_name, "operator-a");
        assert_eq!(access[0].observed_at, before);
        assert_eq!(access[0].recorded_at.0, before.0 + 1);
        let prepared_at = book_head(&f.book);
        assert_eq!(
            prepared_at, access[0].recorded_at,
            "plan delivery publishes only its audit receipt"
        );
        assert_eq!(text(&plan, "authority"), "issued-token");
        operator_action(&plan, &f.dir.join("book"));
        let bytes = text(&plan, "bytes");
        let (exit, wrong) = f.run(&other, &["commit", "--plan", "-"], Some(bytes));
        assert_eq!(exit, 6, "{}", wrong.render());
        assert_eq!(text(&wrong, "refusal_id"), "FA-REF-034");
        assert_eq!(book_head(&f.book), prepared_at);
        let (exit, refused) = f.run(&preparer, &["commit", "--plan", "-"], Some(bytes));
        assert_eq!(exit, 7, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-007");
        assert_eq!(book_head(&f.book), prepared_at);
        let committed = f.ok(&operator, &["commit", "--plan", "-"], Some(bytes));
        assert_eq!(
            text(&committed, "event"),
            if batch {
                "batch_plan_committed"
            } else {
                "plan_committed"
            }
        );
        let recorded = book_head(&f.book);
        f.ok(&operator, &["commit", "--plan", "-"], Some(bytes));
        assert_eq!(
            book_head(&f.book),
            recorded,
            "exact retry does not release twice"
        );
    }
}

#[test]
fn ordinary_cli_binds_human_operator_tokens_and_keeps_confirmation_explicit() {
    let dir = directory();
    let invoke = |words: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(["--book", "book", "--json"])
            .args(words)
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .unwrap();
        let captured = Captured {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        };
        (output.status.code().unwrap_or(-1), event(&captured))
    };
    for words in [
        vec!["book", "create", "--name", "Human token CLI"],
        vec!["period", "create", "--fiscal-year", "2026"],
        vec!["period", "open", PERIOD],
        vec![
            "capability",
            "issue",
            "--holder",
            "human-witness",
            "--profile",
            "human",
            "--op",
            "witness",
            "--out",
            "witness.token",
            "--grant",
            "issue_capability",
            "--grant",
            "witness",
        ],
        vec![
            "capability",
            "issue",
            "--holder",
            "human-controller",
            "--profile",
            "human",
            "--op",
            "close",
            "--out",
            "controller.token",
            "--grant",
            "issue_capability",
            "--grant",
            "close",
        ],
        vec![
            "capability",
            "issue",
            "--holder",
            "human-schema",
            "--profile",
            "human",
            "--op",
            "schema_change",
            "--out",
            "schema.token",
            "--grant",
            "issue_capability",
            "--grant",
            "schema_change",
        ],
    ] {
        let (exit, event) = invoke(&words);
        assert_eq!(exit, 0, "{words:?}: {}", event.render());
    }
    std::fs::write(
        dir.join("account.json"),
        r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#,
    )
    .unwrap();
    let (exit, refused) = invoke(&[
        "--token",
        "witness.token",
        "chart",
        "open",
        "account.json",
        "--opened",
        "2026-03-01",
    ]);
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-011");
    let (exit, opened) = invoke(&[
        "--token",
        "schema.token",
        "chart",
        "open",
        "account.json",
        "--opened",
        "2026-03-01",
    ]);
    assert_eq!(exit, 0, "{}", opened.render());
    assert_eq!(text(&opened, "action"), "open");
    assert_eq!(text(&opened, "code"), "6100");
    assert_eq!(
        field(&opened, "authority")
            .get("profile")
            .and_then(Json::as_str),
        Some("Human")
    );
    let (exit, checkpoint) = invoke(&["--token", "witness.token", "checkpoint", "create"]);
    assert_eq!(exit, 0, "{}", checkpoint.render());
    assert_eq!(
        field(&checkpoint, "authority")
            .get("profile")
            .and_then(Json::as_str),
        Some("Human")
    );
    let (exit, refused) = invoke(&[
        "--token",
        "controller.token",
        "period",
        "close",
        PERIOD,
        "--reason",
        "Scheduled",
    ]);
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-007");
    let (exit, closed) = invoke(&[
        "--token",
        "controller.token",
        "period",
        "close",
        PERIOD,
        "--reason",
        "Scheduled",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{}", closed.render());
    assert_eq!(text(&closed, "to"), "Closed");
}

/// fa-1ws6: `fa --token` confines host paths to its working directory. Run
/// from inside another book's directory, the session reaches no host file,
/// yet a command that names none still runs, and one that names a file is
/// refused with the reason. Control: the same file command from outside
/// every book is admitted.
#[test]
fn a_token_session_run_inside_another_book_names_no_host_file() {
    let dir = directory();
    let book = dir.join("book").display().to_string();
    let invoke = |cwd: &Path, words: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(cwd)
            .args(["--book", book.as_str(), "--json"])
            .args(words)
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .unwrap();
        let captured = Captured {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        };
        (output.status.code().unwrap_or(-1), event(&captured))
    };
    let witness = dir.join("witness.token").display().to_string();
    let schema = dir.join("schema.token").display().to_string();
    for words in [
        vec!["book", "create", "--name", "Served by token"],
        vec!["period", "create", "--fiscal-year", "2026"],
        vec!["period", "open", PERIOD],
        vec![
            "capability",
            "issue",
            "--holder",
            "human-witness",
            "--profile",
            "human",
            "--op",
            "witness",
            "--out",
            witness.as_str(),
            "--grant",
            "issue_capability",
            "--grant",
            "witness",
        ],
        vec![
            "capability",
            "issue",
            "--holder",
            "human-schema",
            "--profile",
            "human",
            "--op",
            "schema_change",
            "--out",
            schema.as_str(),
            "--grant",
            "issue_capability",
            "--grant",
            "schema_change",
        ],
    ] {
        let (exit, event) = invoke(&dir, &words);
        assert_eq!(exit, 0, "{words:?}: {}", event.render());
    }
    // A second book beside it, holding the same account file.
    let other = dir.join("other");
    let created = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&dir)
        .args([
            "--book", "other", "--json", "book", "create", "--name", "Other",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .unwrap();
    assert!(created.status.success(), "{created:?}");
    let account = r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#;
    std::fs::write(dir.join("account.json"), account).unwrap();
    std::fs::write(other.join("account.json"), account).unwrap();

    let (exit, checkpoint) = invoke(&other, &["--token", &witness, "checkpoint", "create"]);
    assert_eq!(exit, 0, "{}", checkpoint.render());
    let open = [
        "--token",
        schema.as_str(),
        "chart",
        "open",
        "account.json",
        "--opened",
        "2026-03-01",
    ];
    let (exit, refused) = invoke(&other, &open);
    assert_eq!(exit, 2, "{}", refused.render());
    // The withheld root's reason, not the refusal of a path inside a book
    // that a root set to the working directory would give.
    let rendered = refused.render();
    assert!(
        rendered.contains("the working directory")
            && rendered.contains("lies inside the book directory")
            && rendered.contains("reaches no host file"),
        "{rendered}"
    );
    let (exit, opened) = invoke(&dir, &open);
    assert_eq!(exit, 0, "{}", opened.render());
    assert_eq!(text(&opened, "code"), "6100");
}
