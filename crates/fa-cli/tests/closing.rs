//! First close, delta reclose and independent approvals across real processes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

#[path = "closing/case.rs"]
mod case;
#[path = "closing/checkpoint.rs"]
mod checkpoint;
#[path = "closing/run.rs"]
mod close_run;
#[path = "closing/draft_review.rs"]
mod draft_review;
#[path = "closing/equity_certificate.rs"]
mod equity_certificate;
#[path = "closing/functional.rs"]
mod functional;
#[path = "cli_support/older_book.rs"]
mod older_book;
#[path = "cli_support/signing_key.rs"]
mod signing_key;
#[path = "closing/xbrl.rs"]
mod xbrl;

use signing_key::signing_key;

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let result = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(result.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&result.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}\n{stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("args={args:?}: {error}\n{stdout}\n{stderr}"));
    (
        result.status.code().unwrap_or(-1),
        json::parse(lines[0]).expect("robot line"),
    )
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, line) = run(book, args);
    assert_eq!(code, 0, "args={args:?}: {}", line.render());
    line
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
        value => panic!("{key}: {value:?}"),
    }
}

fn head(book: &Path) -> i128 {
    integer(get(&ok(book, &["book", "info"]), "coordinate"), "known_at")
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path.display().to_string()
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

const CHART: &str = r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#;

impl Fixture {
    fn new(with_routes: bool) -> Self {
        Self::with_chart(with_routes, CHART)
    }

    fn with_chart(with_routes: bool, chart: &str) -> Self {
        Self::with_chart_and_keys(with_routes, chart, None)
    }

    fn with_chart_and_keys(with_routes: bool, chart: &str, development_keys: Option<u8>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let next = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("fa-closing-cli-{}-{next}", std::process::id()));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create {}: {error}", dir.display()),
            }
        };
        let book = dir.join("book");
        if let Some(seed) = development_keys {
            let keys = fa::BookKeys::for_development(seed);
            let created = fa::Book::create_dir(
                &book,
                keys.clone(),
                fa_journal::BookSpec {
                    book_id: fa_model::Id128([seed; 16]),
                    name: "Closing Co".into(),
                    base_unit: fa_money::UnitRegistry::embedded()
                        .unwrap()
                        .lookup("USD")
                        .unwrap(),
                    calendar: fa_time::FiscalCalendar::monthly("closing-functional", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: Some(fa_time::DateDay::from_ymd(2026, 1, 1).unwrap()),
                },
                fa::Entropy::deterministic(u64::from(seed)),
            )
            .unwrap();
            keys.save(&book.join("book.keys")).unwrap();
            drop(created);
        } else {
            ok(
                &book,
                &[
                    "book",
                    "create",
                    "--name",
                    "Closing Co",
                    "--opening-date",
                    "2026-01-01",
                ],
            );
        }
        let chart = write(&dir, "chart.json", chart);
        ok(&book, &["chart", "import", &chart]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P12"]);
        ok(&book, &["period", "open", "FY2026-CLOSE"]);
        let source = write(
            &dir,
            "source.txt",
            "Reviewed workpaper documenting the sales, expenses and year-end closing computation.",
        );
        let document = ok(
            &book,
            &[
                "document",
                "add",
                &source,
                "--kind",
                "Workpaper",
                "--grade",
                "HumanUpload",
            ],
        );
        let fixture = Self {
            dir,
            book,
            evidence: text(&document, "oid").to_string(),
        };
        if with_routes {
            fixture.map();
        }
        fixture
    }

    fn map(&self) -> Json {
        ok(
            &self.book,
            &[
                "close",
                "map",
                "--route",
                "4000:3000",
                "--route",
                "6000:3000",
                "--effective-from",
                "2026-01-01",
                "--key",
                "routes-2026",
            ],
        )
    }

    fn post(&self, key: &str, debit: &str, credit: &str, amount: &str) -> String {
        let intent = write(
            &self.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-12-30","description":"Actual underlying activity","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        let posted = ok(
            &self.book,
            &["post", "--intent", &intent, "--evidence", &self.evidence],
        );
        text(&posted, "vid").to_string()
    }

    fn review(&self, key: &str) -> (String, Json) {
        let path = self.dir.join(format!("{key}.review")).display().to_string();
        let review = ok(
            &self.book,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                key,
                "--evidence",
                &self.evidence,
                "--review-out",
                &path,
            ],
        );
        assert_eq!(text(&review, "event"), "closing_reviewed");
        (path, review)
    }

    fn close_now(&self, key: &str) -> Json {
        ok(
            &self.book,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                key,
                "--evidence",
                &self.evidence,
                "--yes",
            ],
        )
    }

    fn commit(&self, plan: &str) -> Json {
        ok(
            &self.book,
            &[
                "commit", "--plan", plan, "--grant", "read", "--grant", "close",
            ],
        )
    }

    /// Bundle a certificate and check it without the book, with the arguments
    /// the bundle command prints. The caller has made the checkpoint.
    fn verifies_offline(&self, certificate: &str) {
        let file = |kind: &str| {
            let path = self.dir.join(format!("{certificate}.{kind}"));
            path.display().to_string()
        };
        let (bundle, receipt) = (file("fab"), file("receipt"));
        let produced = ok(
            &self.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &format!("C:{certificate}"),
                "--out",
                &bundle,
                "--receipt-out",
                &receipt,
            ],
        );
        let (_, expected) = text(&produced, "verify")
            .split_once("--expect ")
            .expect("the printed command pins the certificate");
        let argv: Vec<String> = [
            "report",
            &bundle,
            "--key",
            text(&produced, "checkpoint_public_key"),
            "--receipt",
            &receipt,
            "--json",
            "--expect",
        ]
        .into_iter()
        .chain(expected.split_whitespace())
        .map(str::to_string)
        .collect();
        let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
        assert_eq!(
            offline.exit, 0,
            "report {certificate}: {}{}",
            offline.stdout, offline.stderr
        );
    }
}

fn leg_nets(event: &Json) -> BTreeMap<String, i128> {
    let units = fa_money::UnitRegistry::embedded().expect("units");
    let mut nets = BTreeMap::<String, i128>::new();
    for leg in get(event, "legs").as_arr().expect("legs") {
        let amount = fa_money::Amount::parse(text(leg, "amount"), &units).expect("exact amount");
        let signed = match text(leg, "side") {
            "debit" => amount.mantissa,
            "credit" => -amount.mantissa,
            side => panic!("side {side}"),
        };
        let total = nets.entry(text(leg, "account").to_string()).or_default();
        *total = total.checked_add(signed).expect("bounded fixture");
    }
    nets
}

fn closing_agent(f: &Fixture, grants: &[&str], args: &[&str]) -> (u8, Json) {
    let authority = fa_cli::authority::LaunchAuthority::new(
        f.book.clone(),
        None,
        "closing-agent",
        fa_cli::authority::LaunchProfile::Agent,
        grants,
    )
    .expect("fixed Agent authority");
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--json".into());
    let (code, output) = fa_cli::entry::fa_with_authority(
        &argv,
        fa_cli::cli::Files {
            cwd: None,
            stdin: fa_cli::cli::Stdin::Missing,
        },
        &authority,
        true,
    );
    let lines: Vec<_> = output.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}: {output:?}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .expect("registered Agent closing result");
    (code, json::parse(lines[0]).expect("robot line"))
}

#[test]
fn closing_agent_review_rehearses_exact_draft_before_independent_close_promotion() {
    const DRAFT: &str = "reviewed-year-end";
    let f = Fixture::new(true);
    f.post("agent-sale", "1000", "4000", "100.00");
    f.post("agent-expense", "6000", "1000", "20.00");
    let original_rows = get(&ok(&f.book, &["tb", "--period", "FY2026-P12"]), "rows").clone();
    let (code, opened) = closing_agent(&f, &["read", "post"], &["draft", "new", DRAFT]);
    assert_eq!(code, 0, "{}", opened.render());
    let (code, reviewed) = closing_agent(
        &f,
        &["read", "post"],
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2026",
            "--period",
            "FY2026-CLOSE",
            "--key",
            "agent-year-end",
            "--evidence",
            &f.evidence,
            "--review-only",
        ],
    );
    assert_eq!(code, 0, "{}", reviewed.render());
    assert_eq!(text(&reviewed, "event"), "closing_reviewed");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([
            ("3000".into(), -8_000),
            ("4000".into(), 10_000),
            ("6000".into(), -2_000),
        ])
    );
    let append = [
        "close",
        "year-end",
        "--review",
        text(&reviewed, "bytes"),
        "--digest",
        text(&reviewed, "review_digest"),
        "--draft",
        DRAFT,
    ];
    let (code, planned) = closing_agent(&f, &["read", "post"], &append);
    assert_eq!(code, 0, "{}", planned.render());
    assert_eq!(text(&planned, "event"), "draft_planned");
    assert_eq!(
        text(&planned, "proposal_digest"),
        text(&reviewed, "proposal_digest")
    );
    let (code, retried) = closing_agent(&f, &["read", "post"], &append);
    assert_eq!(code, 0, "{}", retried.render());
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        text(&retried, "control_entry"),
        text(&planned, "control_entry")
    );

    // Reopening the durable book checks the actual retained bytes and planner
    // capability, rather than trusting the CLI's description of its result.
    {
        let book = fa::Book::open_dir(
            &f.book,
            fa::BookKeys::load(&f.book.join("book.keys")).unwrap(),
            fa::Entropy::deterministic(930),
        )
        .unwrap();
        let view = book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                DRAFT,
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(view.intents.len(), 1);
        let retained = &view.intents[0];
        assert!(!retained.capability.holds(fa::Op::Close));
        let retained_hex: String = retained
            .intent
            .canonical_bytes()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(retained_hex, text(&reviewed, "bytes"));
    }
    assert_eq!(
        get(&ok(&f.book, &["tb", "--period", "FY2026-P12"]), "rows"),
        &original_rows
    );
    let before_rehearsal = head(&f.book);
    let rehearsed = ok(
        &f.book,
        &[
            "close",
            "dry-run",
            "--period",
            "FY2026-CLOSE",
            "--draft",
            DRAFT,
        ],
    );
    assert_eq!(text(&rehearsed, "event"), "draft_diff");
    assert_eq!(integer(&rehearsed, "plans"), 1);
    for (code, expected) in [
        ("4000", "100.00 USD"),
        ("6000", "-20.00 USD"),
        ("3000", "-80.00 USD"),
    ] {
        let row = get(&rehearsed, "rows")
            .as_arr()
            .unwrap()
            .iter()
            .find(|row| text(row, "code") == code)
            .expect("closing delta");
        assert_eq!(text(row, "delta"), expected);
    }
    assert_eq!(
        head(&f.book),
        before_rehearsal,
        "rehearsal publishes nothing"
    );
    assert_eq!(
        get(&ok(&f.book, &["tb", "--period", "FY2026-P12"]), "rows"),
        &original_rows
    );

    for args in [
        vec!["draft", "promote", DRAFT, "--as", "controller", "--yes"],
        vec![
            "draft",
            "promote",
            DRAFT,
            "--as",
            "closing-agent",
            "--grant",
            "close",
            "--yes",
        ],
    ] {
        let (code, refused) = run(&f.book, &args);
        assert_ne!(
            code,
            0,
            "independent Close authority is mandatory: {}",
            refused.render()
        );
        assert_eq!(head(&f.book), before_rehearsal);
    }
    let promote = [
        "draft",
        "promote",
        DRAFT,
        "--as",
        "controller",
        "--grant",
        "close",
        "--yes",
    ];
    let promoted = ok(&f.book, &promote);
    assert_eq!(text(&promoted, "event"), "draft_promoted");
    assert_eq!(get(&promoted, "entries").as_arr().unwrap().len(), 1);
    assert_eq!(
        get(&promoted, "entries").as_arr().unwrap()[0]
            .as_str()
            .unwrap(),
        text(&planned, "entry")
    );
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));
    assert_eq!(get(&verified, "needs_reclose"), &Json::Bool(false));
    let after = head(&f.book);
    let retried = ok(&f.book, &promote);
    assert_eq!(get(&retried, "already_recorded"), &Json::Bool(true));
    assert_eq!(head(&f.book), after);
}

#[test]
fn closing_agent_review_requires_read_post_and_cannot_become_native_publication() {
    let f = Fixture::new(true);
    let review = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "agent-review",
        "--evidence",
        &f.evidence,
        "--review-only",
    ];
    let before = head(&f.book);
    for grants in [&["read"][..], &["post"][..]] {
        let (code, refused) = closing_agent(&f, grants, &review);
        assert_ne!(code, 0, "{}", refused.render());
        assert_eq!(head(&f.book), before, "authority precedes observation");
    }
    let (code, noop) = closing_agent(&f, &["read", "post"], &review);
    assert_eq!(code, 0, "{}", noop.render());
    assert_eq!(text(&noop, "event"), "closing_noop");
    f.post("authority-sale", "1000", "4000", "10.00");
    let (code, reviewed) = closing_agent(&f, &["read", "post"], &review);
    assert_eq!(code, 0, "{}", reviewed.render());
    let before_denials = head(&f.book);
    let native = [
        "close",
        "year-end",
        "--review",
        text(&reviewed, "bytes"),
        "--digest",
        text(&reviewed, "review_digest"),
        "--dry-run",
    ];
    let (code, refused) = closing_agent(&f, &["read", "post"], &native);
    assert_ne!(
        code,
        0,
        "Agent cannot prepare a native Close plan: {}",
        refused.render()
    );
    assert_eq!(head(&f.book), before_denials);
    let (code, opened) = closing_agent(&f, &["read", "post"], &["draft", "new", "authority-close"]);
    assert_eq!(code, 0, "{}", opened.render());
    let before_denials = head(&f.book);
    for extra in ["--dry-run", "--review-only", "--certify"] {
        let args = [
            "close",
            "year-end",
            "--review",
            text(&reviewed, "bytes"),
            "--digest",
            text(&reviewed, "review_digest"),
            "--draft",
            "authority-close",
            extra,
        ];
        let (code, refused) = closing_agent(&f, &["read", "post"], &args);
        assert_ne!(code, 0, "invalid mixed route: {}", refused.render());
        assert_eq!(head(&f.book), before_denials);
    }
    let (code, refused) = closing_agent(
        &f,
        &["read", "post"],
        &[
            "close",
            "year-end",
            "--review",
            text(&reviewed, "bytes"),
            "--digest",
            &"00".repeat(32),
            "--draft",
            "authority-close",
        ],
    );
    assert_ne!(code, 0, "wrong review digest: {}", refused.render());
    assert_eq!(
        integer(
            get(&ok(&f.book, &["draft", "show", "authority-close"]), "draft"),
            "intents"
        ),
        0
    );
    assert_eq!(run(&f.book, &["verify", "close", "FY2026"]).0, 8);
}

#[test]
fn closing_binary_first_close_delta_reclose_zero_noop_and_exact_plan_retry() {
    let f = Fixture::new(true);
    f.post("sale", "1000", "4000", "100.00");
    f.post("expense", "6000", "1000", "20.00");
    let before = head(&f.book);
    let (path, reviewed) = f.review("first");
    assert_eq!(head(&f.book), before, "review publishes nothing");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([
            ("3000".into(), -8_000),
            ("4000".into(), 10_000),
            ("6000".into(), -2_000),
        ])
    );
    let review_bytes = std::fs::read(&path).expect("saved exact review");
    let intent = fa::PostIntent::decode(&review_bytes).expect("canonical PostIntent");
    assert_eq!(intent.proposal().class, fa_model::EntryClass::CLOSING);
    assert!(intent.approvals().is_empty());
    let plan_path = f.dir.join("first.plan").display().to_string();
    let planned = ok(
        &f.book,
        &[
            "close",
            "year-end",
            "--review",
            &path,
            "--digest",
            text(&reviewed, "review_digest"),
            "--dry-run",
            "--plan-out",
            &plan_path,
        ],
    );
    assert_eq!(text(&planned, "event"), "plan");
    assert_eq!(head(&f.book), before);
    let native_plan =
        fa::PostPlan::decode(&std::fs::read(&plan_path).expect("plan")).expect("native plan");
    assert_eq!(
        native_plan.proposal(),
        intent.proposal(),
        "reopening retains every sealed field"
    );
    let posted = f.commit(&plan_path);
    let after = head(&f.book);
    assert_eq!(after, before + 1, "entry and certificate publish together");
    let retry = f.commit(&plan_path);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(text(&retry, "vid"), text(&posted, "vid"));
    assert_eq!(head(&f.book), after);
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(text(&verified, "event"), "close_verified");
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));
    assert_eq!(get(&verified, "needs_reclose"), &Json::Bool(false));

    f.post("late-sale", "1000", "4000", "10.00");
    assert_eq!(run(&f.book, &["verify", "close", "FY2026"]).0, 8);
    let original_close_at = after.to_string();
    let historical = ok(
        &f.book,
        &[
            "verify",
            "close",
            "FY2026",
            "--as-known-at",
            &original_close_at,
        ],
    );
    assert_eq!(integer(&historical, "known_at"), after);
    assert_eq!(integer(get(&historical, "coordinate"), "known_at"), after);
    assert_eq!(get(&historical, "needs_reclose"), &Json::Bool(false));
    let (_, delta) = f.review("delta");
    assert_eq!(
        leg_nets(&delta),
        BTreeMap::from([("3000".into(), -1_000), ("4000".into(), 1_000),])
    );
    let reclosed = f.close_now("delta-commit");
    assert_eq!(text(&reclosed, "class"), "Closing");
    ok(&f.book, &["verify", "close", "--fiscal-year", "2026"]);
    let before_noop = head(&f.book);
    let noop = f.close_now("zero");
    assert_eq!(text(&noop, "event"), "closing_noop");
    assert_eq!(head(&f.book), before_noop);
    let map = ok(&f.book, &["close", "routes", "--as-of", "2026-12-31"]);
    assert_eq!(get(&map, "found"), &Json::Bool(true));
    assert_eq!(get(&map, "routes").as_arr().expect("map").len(), 2);
    let same_map = f.map();
    assert_eq!(get(&same_map, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        head(&f.book),
        before_noop,
        "fresh seals do not defeat a semantic map retry"
    );
}

#[test]
fn closing_binary_rejects_a_plan_after_real_report_certification() {
    let f = Fixture::new(true);
    f.post("metadata-sale", "1000", "4000", "200.00");
    let (review_path, review) = f.review("metadata-prefix");
    let prepare = |path: &str| {
        ok(
            &f.book,
            &[
                "close",
                "year-end",
                "--review",
                &review_path,
                "--digest",
                text(&review, "review_digest"),
                "--dry-run",
                "--plan-out",
                path,
            ],
        )
    };
    let stale_path = f.dir.join("before-certificate.plan").display().to_string();
    let planned = prepare(&stale_path);
    let basis = integer(&planned, "snapshot_seq");
    assert_eq!(head(&f.book), basis);

    // Exercise genuine native certificate retention, not an injected graph
    // row. This command emits its report and its retained certificate.
    let certified = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args(["tb", "--period", "FY2026-P12", "--certify", "--json"])
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .expect("certify the actual trial balance");
    let stdout = String::from_utf8(certified.stdout).expect("UTF-8 report");
    assert!(
        certified.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&certified.stderr)
    );
    let registry = fa_cli::verbs::registry().expect("registry");
    let lines: Vec<_> = stdout
        .lines()
        .map(|line| {
            registry.check_line(line).expect("registered robot output");
            json::parse(line).expect("report line")
        })
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(text(&lines[0], "event"), "trial_balance");
    assert_eq!(integer(&lines[0], "known_at"), basis);
    assert_eq!(text(&lines[1], "event"), "report_certificate");
    assert_eq!(integer(&lines[1], "recorded_at"), basis + 1);
    let before = head(&f.book);
    assert_eq!(before, basis + 1);

    let (code, refused) = run(
        &f.book,
        &[
            "commit",
            "--plan",
            &stale_path,
            "--grant",
            "read",
            "--grant",
            "close",
        ],
    );
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-034");
    assert_eq!(head(&f.book), before, "the stale close publishes nothing");

    let fresh_path = f.dir.join("after-certificate.plan").display().to_string();
    let fresh = prepare(&fresh_path);
    assert_eq!(integer(&fresh, "snapshot_seq"), before);
    let posted = f.commit(&fresh_path);
    assert_eq!(integer(&posted, "recorded_at"), before + 1);
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));
    assert_eq!(get(&verified, "needs_reclose"), &Json::Bool(false));

    f.post("after-metadata-close", "1000", "4000", "1.00");
    let retry_head = head(&f.book);
    let retry = f.commit(&fresh_path);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(text(&retry, "vid"), text(&posted, "vid"));
    assert_eq!(
        integer(&retry, "recorded_at"),
        integer(&posted, "recorded_at")
    );
    assert_eq!(head(&f.book), retry_head);
}

#[test]
fn closing_binary_closed_reclose_preserves_review_across_independent_approval() {
    let f = Fixture::new(true);
    f.post("sale", "1000", "4000", "100.00");
    f.close_now("first");
    f.post("adjustment", "6000", "1000", "7.00");
    ok(&f.book, &["period", "soft-close", "FY2026-CLOSE"]);
    ok(
        &f.book,
        &[
            "period",
            "close",
            "FY2026-CLOSE",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    let (review_path, reviewed) = f.review("approved-reclose");
    let before_denial = head(&f.book);
    let (denied, _) = run(
        &f.book,
        &[
            "close",
            "year-end",
            "--review",
            &review_path,
            "--digest",
            text(&reviewed, "review_digest"),
            "--dry-run",
        ],
    );
    assert_ne!(
        denied, 0,
        "Closed period requires an actual independent approval"
    );
    assert_eq!(head(&f.book), before_denial);
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--proposal",
            text(&reviewed, "proposal_digest"),
            "--as",
            "reviewer",
            "--sign-key",
            &signing_key(&f.book, "reviewer"),
        ],
    );
    assert!(head(&f.book) > integer(&reviewed, "known_at"));
    let plan_path = f.dir.join("approved.plan").display().to_string();
    ok(
        &f.book,
        &[
            "close",
            "year-end",
            "--review",
            &review_path,
            "--digest",
            text(&reviewed, "review_digest"),
            "--approval",
            text(&approval, "approval_vid"),
            "--dry-run",
            "--plan-out",
            &plan_path,
        ],
    );
    f.commit(&plan_path);
    ok(&f.book, &["verify", "close", "FY2026"]);
}

/// No closing entry posts without a document, and a review binds what it
/// cites. A review that cites nothing is only for reading, so it says what to
/// add instead of recommending a commit that would be refused (fa-qk45).
#[test]
fn a_closing_review_without_evidence_names_the_step_that_is_missing() {
    let f = Fixture::new(true);
    f.post("sale", "1000", "4000", "15.00");
    let year_end = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "bare",
    ];
    let commands = |review: &Json| -> Vec<String> {
        review
            .get("next_actions")
            .and_then(Json::as_arr)
            .expect("next_actions")
            .iter()
            .map(|action| text(action, "command").to_string())
            .collect()
    };
    let bare = ok(&f.book, &[&year_end[..], &["--review-only"]].concat());
    let next = commands(&bare);
    assert_eq!(
        next,
        [
            "fa document add <file> --kind Workpaper --json",
            "fa close year-end --fiscal-year 2026 --period FY2026-CLOSE --key 'bare' --evidence <oid> --review-only --json",
        ]
    );
    let before = head(&f.book);
    let (code, refused) = run(&f.book, &[&year_end[..], &["--yes"]].concat());
    assert_eq!((code, head(&f.book)), (3, before));
    assert_eq!(text(get(&refused, "refusal"), "code"), "FA-REF-080");

    // The second command as printed, with the document's id in its place.
    let typed = next[1].replace("<oid>", &f.evidence).replace('\'', "");
    let words: Vec<&str> = typed
        .split(' ')
        .filter(|word| !["fa", "--json"].contains(word))
        .collect();
    let after_cited = commands(&ok(&f.book, &words));
    let commit = after_cited.first().expect("a next step");
    assert!(
        commit.starts_with("fa close year-end --review ") && commit.contains(" --yes"),
        "{commit}"
    );
}

#[test]
fn closing_binary_missing_routes_and_same_net_source_replacement_refuse_without_writes() {
    let f = Fixture::new(false);
    f.post("sale", "1000", "4000", "15.00");
    let before = head(&f.book);
    let (code, _) = run(
        &f.book,
        &[
            "close",
            "year-end",
            "--fiscal-year",
            "2026",
            "--period",
            "FY2026-CLOSE",
            "--key",
            "missing",
            "--review-only",
        ],
    );
    assert_ne!(code, 0);
    assert_eq!(head(&f.book), before);
    let (code, _) = run(
        &f.book,
        &[
            "close",
            "map",
            "--route",
            "4000:1000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "bad-target",
        ],
    );
    assert_ne!(code, 0, "Cash cannot be the closing destination");
    assert_eq!(head(&f.book), before);
    f.map();
    let (path, review) = f.review("stale");
    f.post("net-add", "1000", "4000", "1.00");
    f.post("net-remove", "4000", "1000", "1.00");
    let after_source_change = head(&f.book);
    let (code, _) = run(
        &f.book,
        &[
            "close",
            "year-end",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "equal net is not equal contribution provenance");
    assert_eq!(head(&f.book), after_source_change);
}

/// The statement of changes in equity (plan §12.1) ties through a real
/// year-end close: before it, net income sits in unclosed earnings; the
/// Closing entry moves it into retained earnings as a closing transfer that
/// nets to zero, and every total stays the same. A read at the pre-close
/// frontier still answers that frontier, and a role the chart cannot carry
/// is refused before any output.
#[test]
fn equity_roll_forward_ties_issuances_distributions_and_net_income_through_a_year_end_close() {
    let f = Fixture::with_chart(
        true,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"3100","name":"Common stock","type":"Equity","unit":"USD"},
            {"code":"3200","name":"Dividends","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    f.post("issue", "1000", "3100", "500.00");
    f.post("sale", "1000", "4000", "100.00");
    f.post("expense", "6000", "1000", "20.00");
    f.post("dividend", "3200", "1000", "30.00");
    let base = [
        "statement",
        "equity-roll-forward",
        "--from",
        "2026-01-01",
        "--to",
        "2026-12-31",
        "--issuance",
        "3100",
        "--distribution",
        "3200",
    ];
    let equity = |extra: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        ok(&f.book, &args)
    };
    let check = |event: &Json, when: &str, expected: &[(&str, &str)]| {
        assert_eq!(text(event, "event"), "equity_roll_forward", "{when}");
        let units = get(event, "units").as_arr().expect("units");
        assert_eq!(units.len(), 1, "{when}: one unit, USD");
        for (field, value) in expected {
            assert_eq!(text(&units[0], field), *value, "{when}: {field}");
        }
    };
    let kinds = |event: &Json| -> Vec<(String, String, String)> {
        get(event, "movements")
            .as_arr()
            .expect("movements")
            .iter()
            .map(|m| {
                (
                    text(m, "kind").to_string(),
                    text(m, "account").to_string(),
                    format!("{} {}", text(m, "side"), text(m, "amount")),
                )
            })
            .collect()
    };
    let before_close = head(&f.book);
    let before = equity(&[]);
    let totals = [
        ("opening_total_equity", "0.00 USD"),
        ("net_income", "80.00 USD"),
        ("issuances", "500.00 USD"),
        ("distributions", "-30.00 USD"),
        ("other_equity_movements", "0.00 USD"),
        ("closing_transfers_net", "0.00 USD"),
        ("net_equity_change", "550.00 USD"),
        ("closing_total_equity", "550.00 USD"),
        ("tie_out_residual", "0.00 USD"),
    ];
    check(&before, "before the close", &totals);
    check(
        &before,
        "before the close",
        &[
            ("closing_contributed_equity", "470.00 USD"),
            ("closing_unclosed_earnings", "80.00 USD"),
        ],
    );
    // The closing stocks are the balance sheet's at --to: posted equity,
    // unclosed earnings and their total, all credit-normal.
    let ties_to_balance_sheet = |event: &Json, when: &str| {
        let sheet = ok(
            &f.book,
            &["statement", "balance-sheet", "--for", "FY2026-P12"],
        );
        let line = |code: &str| {
            let lines = get(&sheet, "lines").as_arr().expect("lines");
            let line = lines
                .iter()
                .find(|line| text(line, "code") == code)
                .unwrap_or_else(|| panic!("{when}: no {code} line in {}", sheet.render()));
            line.get("amounts").and_then(Json::as_arr).expect("amounts")[0]
                .as_str()
                .expect("an amount")
                .to_string()
        };
        let units = get(event, "units").as_arr().expect("units");
        for (statement, sheet_line) in [
            ("closing_contributed_equity", "equity"),
            ("closing_unclosed_earnings", "unclosed_earnings"),
            ("closing_total_equity", "total_equity"),
        ] {
            assert_eq!(
                text(&units[0], statement),
                line(sheet_line),
                "{when}: {statement} is the balance sheet's {sheet_line}"
            );
        }
    };
    ties_to_balance_sheet(&before, "before the close");
    let movement = |kind: &str, account: &str, amount: &str| {
        (kind.to_string(), account.to_string(), amount.to_string())
    };
    assert_eq!(
        kinds(&before),
        [
            movement("issuance", "3100", "credit 500.00 USD"),
            movement("distribution", "3200", "debit 30.00 USD"),
        ],
        "revenue and expense legs are net income, not equity movements"
    );
    assert_eq!(integer(&before, "movement_count"), 2);

    let closed = f.close_now("equity-close");
    assert_eq!(text(&closed, "class"), "Closing");
    let after = equity(&[]);
    check(&after, "after the close", &totals);
    check(
        &after,
        "after the close",
        &[
            ("closing_contributed_equity", "550.00 USD"),
            ("closing_unclosed_earnings", "0.00 USD"),
        ],
    );
    let mut transfers: Vec<_> = kinds(&after)
        .into_iter()
        .filter(|(kind, _, _)| kind == "closing_transfer")
        .map(|(_, account, amount)| (account, amount))
        .collect();
    transfers.sort();
    // The year-end close posts one leg per route into retained earnings
    // (revenue's credit and expense's debit), not their net.
    assert_eq!(
        transfers,
        [
            ("3000".to_string(), "credit 100.00 USD".to_string()),
            ("3000".to_string(), "debit 20.00 USD".to_string()),
            ("4000".to_string(), "debit 100.00 USD".to_string()),
            ("6000".to_string(), "credit 20.00 USD".to_string()),
        ],
        "every leg of the Closing entry is the closing transfer"
    );
    ties_to_balance_sheet(&after, "after the close");

    let as_known = equity(&["--as-known-at", &before_close.to_string()]);
    assert_eq!(integer(&as_known, "known_at"), before_close);
    check(&as_known, "at the pre-close frontier", &totals);
    assert_eq!(
        get(&as_known, "units"),
        get(&before, "units"),
        "a recorded frontier answers as it did"
    );

    let after_close = head(&f.book);
    for (why, args) in [
        (
            "an asset is not an equity account",
            &["--issuance", "1000"][..],
        ),
        ("one account in two roles", &["--distribution", "3100"][..]),
        (
            "a date window, not a period code",
            &["--for", "FY2026-P12"][..],
        ),
        (
            "duplicate certificate paths",
            &[
                "--certificate-out",
                "first.cert",
                "--certificate-out",
                "second.cert",
            ][..],
        ),
    ] {
        let mut args_ = base.to_vec();
        args_.extend_from_slice(args);
        let (code, line) = run(&f.book, &args_);
        assert_eq!(code, 2, "{why}: {}", line.render());
        assert_eq!(text(&line, "event"), "error", "{why}");
    }
    let mut unknown = base.to_vec();
    unknown.extend_from_slice(&["--issuance", "3999"]);
    let (code, line) = run(&f.book, &unknown);
    assert_eq!(code, 3, "{}", line.render());
    assert!(
        line.render().contains("\"refusal_id\":\"FA-REF-004\""),
        "{}",
        line.render()
    );
    assert_eq!(
        head(&f.book),
        after_close,
        "reads and refusals write nothing"
    );
}

/// fa-wbwd: two expense accounts became headings after they were used. The
/// year still closes what they hold, a hold on one still posts and supersedes
/// the reports issued without it, an old entry can still be reversed, and a
/// recipient without the book reaches the closed amounts.
#[test]
fn a_year_closes_after_an_expense_account_became_a_summary() {
    let f = Fixture::with_chart(
        false,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
            {"code":"6100","name":"Travel","type":"Expense","unit":"USD"}
        ]}"#,
    );
    f.post("sale", "1000", "4000", "100.00");
    let rent = f.post("rent", "6000", "1000", "30.00");
    let hold = write(
        &f.dir,
        "hold.json",
        r#"{"effective_date":"2026-12-30","description":"Flight on order","idempotency_key":"flight-hold","legs":[{"side":"debit","account":"6100","amount":"20.00 USD"},{"side":"credit","account":"1000","amount":"20.00 USD"}]}"#,
    );
    let hold = ok(
        &f.book,
        &["reserve", "--intent", &hold, "--evidence", &f.evidence],
    );
    for code in ["6000", "6100"] {
        // Too early: the refusal gives the first date that works.
        let (exit, refused) = run(&f.book, &["chart", "promote", code, "--on", "2026-12-01"]);
        assert_eq!(exit, 3, "{}", refused.render());
        assert!(
            refused
                .render()
                .contains(&format!("`fa chart promote {code} --on 2026-12-30`")),
            "{}",
            refused.render()
        );
        ok(&f.book, &["chart", "promote", code, "--on", "2026-12-30"]);
    }
    // A closing map recorded after the promotion may still name them.
    ok(
        &f.book,
        &[
            "close",
            "map",
            "--route",
            "4000:3000",
            "--route",
            "6000:3000",
            "--route",
            "6100:3000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "routes-2026",
        ],
    );

    let certify = |args: &[&str]| {
        let args = [args, &["--for", "FY2026-P12", "--certify"]].concat();
        let (code, events) = equity_certificate::many(&f.book, &args);
        assert_eq!(code, 0, "{args:?}: {events:?}");
        let certificate = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap_or_else(|| panic!("{args:?}: no certificate in {events:?}"));
        // A certificate that replays only against its request prints it.
        let expected = text(certificate, "replay_command")
            .split_once(" --expect '")
            .and_then(|(_, rest)| rest.split_once('\''))
            .map(|(request, _)| request.to_string());
        let oid = text(certificate, "oid").to_string();
        (events[0].clone(), (oid, expected))
    };
    let income = || certify(&["statement", "income-statement"]);
    let equity = || certify(&["statement", "equity-roll-forward"]);
    let net_income = |event: &Json| {
        let units = get(event, "units").as_arr().expect("units");
        text(&units[0], "net_income").to_string()
    };
    let status = |(oid, expected): &(String, Option<String>)| {
        let mut args = vec!["certificate", "status", oid.as_str()];
        if let Some(request) = expected {
            args.extend(["--expect", request]);
        }
        let status = ok(&f.book, &args);
        let later = get(&status, "later_entries").as_arr().expect("later");
        (text(&status, "status").to_string(), later.to_vec())
    };
    let ((_, income_before), (report, equity_before)) = (income(), equity());
    assert_eq!(net_income(&report), "70.00 USD", "a hold is not an expense");
    for oid in [&income_before, &equity_before] {
        assert_eq!(status(oid), ("Current".to_string(), Vec::new()));
    }

    // Travel was on neither report. The hold's posting puts it on both.
    let flight = write(
        &f.dir,
        "flight.json",
        &format!(
            r#"{{"resolves":"{}","effective_date":"2026-12-31","description":"Flight taken","idempotency_key":"flight","legs":[{{"side":"debit","account":"6100","amount":"20.00 USD"}},{{"side":"credit","account":"1000","amount":"20.00 USD"}}]}}"#,
            text(&hold, "vid")
        ),
    );
    let flight = ok(&f.book, &["resolve", "--intent", &flight]);
    for oid in [&income_before, &equity_before] {
        assert_eq!(
            status(oid),
            (
                "SupersededBy".to_string(),
                vec![Json::Str(text(&flight, "vid").to_string())]
            )
        );
    }
    assert_eq!(net_income(&equity().0), "50.00 USD");

    let (_, reviewed) = f.review("year-end-2026");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([
            ("3000".into(), -5_000),
            ("4000".into(), 10_000),
            ("6000".into(), -3_000),
            ("6100".into(), -2_000),
        ])
    );
    f.close_now("year-end-2026");
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));

    // The functional report replays the closing entry against its routes.
    let reports = [
        equity().1.0,
        certify(&["statement", "balance-sheet", "--functional"]).1.0,
    ];
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    for oid in &reports {
        f.verifies_offline(oid);
    }

    // The rent was a mistake after all: its entry can still be reversed, and
    // the year closes again.
    ok(&f.book, &["reverse", &rent, "--reason", "DataEntryError"]);
    assert_eq!(run(&f.book, &["verify", "close", "FY2026"]).0, 8);
    let (_, delta) = f.review("reclose-2026");
    assert_eq!(
        leg_nets(&delta),
        BTreeMap::from([("3000".into(), -3_000), ("6000".into(), 3_000)])
    );
    f.close_now("reclose-2026");
    ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(net_income(&equity().0), "80.00 USD");
}

/// Revenue, two kinds of capped expense, and retained earnings that may not go
/// below zero.
const LIMITED_CHART: &str = r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD","lower_bound":"0.00"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD","upper_bound":"50.00","limit_scope":"period"},
            {"code":"6100","name":"Travel","type":"Expense","unit":"USD","lower_bound":"0.00","upper_bound":"25.00"}
        ]}"#;

fn limited_fixture() -> Fixture {
    let f = Fixture::with_chart(false, LIMITED_CHART);
    ok(
        &f.book,
        &[
            "close",
            "map",
            "--route",
            "4000:3000",
            "--route",
            "6000:3000",
            "--route",
            "6100:3000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "routes-2026",
        ],
    );
    f
}

/// A budget cap, a lifetime limit and a covenant on retained earnings do not
/// keep a year open: the close is judged by them as any other entry is. They
/// hold afterwards, and a recipient without the book verifies the closed year.
#[test]
fn a_year_closes_while_its_accounts_have_balance_limits() {
    let f = limited_fixture();
    f.post("sale", "1000", "4000", "100.00");
    f.post("rent", "6000", "1000", "30.00");
    f.post("travel", "6100", "1000", "20.00");
    let refused = |key: &str, debit: &str, amount: &str, refusal: &str| {
        let intent = write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-12-30","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
            ),
        );
        let args = ["post", "--intent", &intent, "--evidence", &f.evidence];
        let (code, event) = run(&f.book, &args);
        assert_eq!(code, 3, "{key}: {}", event.render());
        assert_eq!(text(&event, "refusal_id"), refusal, "{key}");
    };
    refused("travel-over", "6100", "5.01", "FA-REF-091");

    let (_, reviewed) = f.review("year-end-2026");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([
            ("3000".into(), -5_000),
            ("4000".into(), 10_000),
            ("6000".into(), -3_000),
            ("6100".into(), -2_000),
        ])
    );
    f.close_now("year-end-2026");
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));
    ok(&f.book, &["verify", "availability"]);

    // The limits are still in force: 50.00 of retained earnings can be paid
    // out, December's rent budget is as it was, and travel starts at zero.
    refused("dividend-over", "3000", "50.01", "FA-REF-090");
    refused("rent-over", "6000", "20.01", "FA-REF-091");
    refused("travel-over-again", "6100", "25.01", "FA-REF-091");
    f.post("dividend", "3000", "1000", "50.00");

    let (code, events) = equity_certificate::many(
        &f.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P12",
            "--functional",
            "--certify",
        ],
    );
    assert_eq!(code, 0, "{events:?}");
    let certificate = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .expect("the certificate");
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    f.verifies_offline(text(certificate, "oid"));
}

/// An expense account opened with its end declared, for a fair in December.
/// Its year closes with the map the refusal prints, the income statement keeps
/// the amount, and a recipient without the book reaches it too.
#[test]
fn a_year_closes_after_an_expense_account_reached_its_declared_end() {
    let f = Fixture::new(true);
    let booth = write(
        &f.dir,
        "booth.json",
        r#"{"code":"6970","name":"Fair booth","type":"Expense","unit":"USD"}"#,
    );
    ok(
        &f.book,
        &[
            "chart",
            "open",
            &booth,
            "--opened",
            "2026-01-01",
            "--closed",
            "2026-12-31",
        ],
    );
    f.post("sale", "1000", "4000", "500.00");
    f.post("booth", "6970", "1000", "128.00");
    let late = write(
        &f.dir,
        "late.json",
        r#"{"effective_date":"2026-12-31","description":"A day too late","idempotency_key":"late","legs":[{"side":"debit","account":"6970","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let (exit, refused) = run(
        &f.book,
        &["post", "--intent", &late, "--evidence", &f.evidence],
    );
    assert_eq!(exit, 3, "{}", refused.render());
    assert!(text(&refused, "message").contains("outside its effective interval"));

    let year_end = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "close-2026",
        "--evidence",
        &f.evidence,
        "--review-only",
    ];
    let (exit, refused) = run(&f.book, &year_end);
    assert_eq!(exit, 3, "{}", refused.render());
    let words = get(get(get(&refused, "refusal"), "fix"), "argv");
    let words = words.as_arr().expect("a command").iter();
    let map: Vec<_> = words.map(|word| word.as_str().expect("a word")).collect();
    assert!(map.contains(&"6970:3000"), "{map:?}");
    ok(&f.book, &map);

    let (_, reviewed) = f.review("close-2026");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([
            ("3000".into(), -37_200),
            ("4000".into(), 50_000),
            ("6970".into(), -12_800),
        ])
    );
    f.close_now("close-2026");
    ok(&f.book, &["verify", "close", "FY2026"]);

    let certify = |statement: &[&str]| {
        let args = [statement, &["--for", "FY2026-P12", "--certify"]].concat();
        let (code, events) = equity_certificate::many(&f.book, &args);
        assert_eq!(code, 0, "{args:?}: {events:?}");
        let certificate = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .expect("the certificate");
        (events[0].clone(), text(certificate, "oid").to_string())
    };
    let (income, _) = certify(&["statement", "income-statement"]);
    assert!(
        income.render().contains("128.00 USD"),
        "{}",
        income.render()
    );
    let lines = get(&income, "lines").as_arr().expect("lines").iter();
    let earned: Vec<_> = lines
        .filter(|line| text(line, "code") == "net_income")
        .map(|line| get(line, "amounts").render())
        .collect();
    assert_eq!(earned, [r#"["372.00 USD"]"#]);
    // The functional report replays the closing entry against its routes.
    let (_, functional) = certify(&["statement", "balance-sheet", "--functional"]);
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    f.verifies_offline(&functional);
}

/// A loss would take retained earnings below their covenant. The close says so
/// before anyone signs it, writes nothing, and its own advice leads out.
#[test]
fn a_close_that_breaks_a_limit_is_refused_before_review_and_names_the_way_out() {
    let f = limited_fixture();
    f.post("rent", "6000", "1000", "30.00");
    let before = head(&f.book);
    let close = |last: &str| {
        run(
            &f.book,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                "year-end-2026",
                "--evidence",
                &f.evidence,
                last,
            ],
        )
    };
    for last in ["--review-only", "--yes"] {
        let (code, refused) = close(last);
        assert_eq!(code, 3, "{last}: {}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-090", "{last}");
        assert!(
            refused.render().contains(
                "`fa chart limit clear 3000 --reason year-end-close --review-out year-end-limit.review`"
            ),
            "{last}: {}",
            refused.render()
        );
    }
    assert_eq!(head(&f.book), before, "a refused close writes nothing");

    let path = f.dir.join("year-end-limit.review").display().to_string();
    let review = ok(
        &f.book,
        &[
            "chart",
            "limit",
            "clear",
            "3000",
            "--reason",
            "year-end-close",
            "--review-out",
            &path,
        ],
    );
    let digest = text(&review, "review_digest");
    // The prepared change names what completes it.
    let steps: Vec<_> = get(&review, "next_actions")
        .as_arr()
        .expect("next_actions")
        .iter()
        .map(|step| text(step, "command"))
        .collect();
    assert_eq!(
        steps,
        [
            format!(
                "fa approve --review '{path}' --digest {digest} --as <approver> --sign-key <key-file> --json"
            ),
            format!(
                "fa chart limit clear --review '{path}' --digest {digest} --approval <approval-vid> --json"
            ),
        ]
    );
    let approval = ok(
        &f.book,
        &[
            "approve",
            "--review",
            &path,
            "--digest",
            digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    ok(
        &f.book,
        &[
            "chart",
            "limit",
            "clear",
            "--review",
            &path,
            "--digest",
            digest,
            "--approval",
            text(&approval, "approval_vid"),
        ],
    );
    let (code, closed) = close("--yes");
    assert_eq!(code, 0, "{}", closed.render());
    ok(&f.book, &["verify", "close", "FY2026"]);
    ok(&f.book, &["verify", "availability"]);
    let (code, checks) = equity_certificate::many(&f.book, &["verify", "book"]);
    assert_eq!(code, 0, "{checks:?}");
}

/// Each obstacle between a year and its close is removed by the command its own
/// refusal gives, and one refusal names every account the map lacks.
#[test]
fn a_refused_close_gives_the_commands_that_let_the_year_close() {
    let f = Fixture::with_chart(
        false,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
            {"code":"3100","name":"Paid-in capital","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    let review = |year: &str| {
        let period = format!("FY{year}-CLOSE");
        run(
            &f.book,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                year,
                "--period",
                &period,
                "--key",
                "year-end",
                "--evidence",
                &f.evidence,
                "--review-only",
            ],
        )
    };
    // The refusal's message, and the command it offers.
    let refused = |year: &str| {
        let (code, line) = review(year);
        assert_eq!(code, 3, "{}", line.render());
        assert_eq!(text(&line, "refusal_id"), "FA-REF-102");
        let argv = match get(&line, "refusal")
            .get("fix")
            .and_then(|fix| fix.get("argv"))
        {
            Some(Json::Arr(words)) => words
                .iter()
                .map(|word| word.as_str().expect("word").to_string())
                .collect(),
            _ => Vec::new(),
        };
        (text(&line, "message").to_string(), argv)
    };
    let follow = |argv: &[String]| {
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        ok(&f.book, &words)
    };
    let open = |code: &str, kind: &str, roles: &str| {
        let account = write(
            &f.dir,
            &format!("{code}.json"),
            &format!(
                r#"{{"code":"{code}","name":"Account {code}","type":"{kind}","unit":"USD","roles":[{roles}]}}"#
            ),
        );
        ok(
            &f.book,
            &["chart", "open", &account, "--opened", "2026-06-01"],
        );
    };

    // A year whose closing period does not exist, then exists but is not open.
    let (message, argv) = refused("2027");
    assert!(
        message.contains("FY2027-CLOSE does not exist yet"),
        "{message}"
    );
    follow(&argv);
    let (message, argv) = refused("2027");
    assert!(
        message.contains("FY2027-CLOSE is not open yet"),
        "{message}"
    );
    follow(&argv);

    // The first close of a book has no map. Retained earnings receive it.
    f.post("sale", "1000", "4000", "100.00");
    let (message, argv) = refused("2026");
    assert!(
        message.contains("no journaled closing route map"),
        "{message}"
    );
    assert_eq!(text(&follow(&argv), "event"), "closing_routes_recorded");
    assert_eq!(review("2026").0, 0);

    // Accounts opened after the map: named together.
    open("6100", "Expense", "");
    open("6200", "Expense", "");
    f.post("travel", "6100", "1000", "7.00");
    f.post("training", "6200", "1000", "5.00");
    let (message, argv) = refused("2026");
    assert!(
        message.contains("no reviewed closing destination: 6100, 6200"),
        "{message}"
    );
    follow(&argv);
    assert_eq!(review("2026").0, 0);

    // The destination ends within the year. Without a successor the choice
    // stays with the reader; with one, the whole map moves to it.
    ok(&f.book, &["chart", "close", "3000", "--on", "2026-07-01"]);
    let (message, argv) = refused("2026");
    assert!(
        message
            .contains("account 3000, where 4000, 6100, 6200 close to, is not open on 2026-12-31"),
        "{message}"
    );
    assert_eq!(argv, Vec::<String>::new());
    open("3200", "Equity", r#""retained_earnings""#);
    let (_, argv) = refused("2026");
    let routes: Vec<_> = argv.iter().filter(|word| word.contains(':')).collect();
    assert_eq!(routes, ["4000:3200", "6000:3200", "6100:3200", "6200:3200"]);
    follow(&argv);
    f.close_now("year-end");
    ok(&f.book, &["verify", "close", "FY2026"]);
}

/// fa-ficc, fa-r8zg.31: an analytic value (a cost center) and a party close
/// with their account, so a book whose expense account requires a cost center
/// or names a vendor still closes its year. The closing entry names neither.
#[test]
fn closing_binary_closes_cost_center_tagged_nominal_legs_with_their_account() {
    let tagged = |f: &Fixture, key: &str, dimension: &str, value: &str| {
        let tag = if dimension == "party" {
            format!(r#""party":"{value}""#)
        } else {
            format!(r#""dimensions":{{"{dimension}":"{value}"}}"#)
        };
        let intent = write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-12-30","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"20.00 USD",{tag}}},{{"side":"credit","account":"1000","amount":"20.00 USD"}}]}}"#
            ),
        );
        ok(
            &f.book,
            &["post", "--intent", &intent, "--evidence", &f.evidence],
        )
    };
    // The dimensions an entry's legs name, as committed.
    let named = |f: &Fixture, posted: &Json| -> Vec<String> {
        let entry = ok(&f.book, &["entry", "show", text(posted, "vid")]);
        get(&entry, "legs")
            .as_arr()
            .expect("legs")
            .iter()
            .flat_map(|leg| get(leg, "dimensions").as_arr().expect("dimensions"))
            .map(|tag| text(tag, "dimension").to_string())
            .collect()
    };
    let f = Fixture::new(true);
    ok(
        &f.book,
        &["dimension", "add", "cost_center", "CC10", "--name", "Ops"],
    );
    ok(&f.book, &["dimension", "require", "cost_center", "6000"]);
    f.post("sale", "1000", "4000", "100.00");
    let spent = tagged(&f, "tagged-expense", "cost_center", "CC10");
    assert_eq!(named(&f, &spent), ["cost_center"]);
    let closed = f.close_now("tagged-close");
    assert_eq!(text(&closed, "class"), "Closing");
    assert!(named(&f, &closed).is_empty());
    let verified = ok(&f.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));

    let g = Fixture::new(true);
    let vendor = write(
        &g.dir,
        "vendor.json",
        r#"{"code":"V1","kind":"Vendor","name":"Vendor"}"#,
    );
    ok(&g.book, &["party", "add", &vendor]);
    let spent = tagged(&g, "party-expense", "party", "V1");
    assert_eq!(named(&g, &spent), ["party"]);
    let (_, reviewed) = g.review("party-close");
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([("3000".into(), 2_000), ("6000".into(), -2_000)])
    );
    let closed = g.close_now("party-close");
    assert_eq!(text(&closed, "class"), "Closing");
    assert!(named(&g, &closed).is_empty());
    let verified = ok(&g.book, &["verify", "close", "FY2026"]);
    assert_eq!(get(&verified, "nominal_zero_at_close"), &Json::Bool(true));
}

#[test]
fn pre_stamp_certify_and_scoped_tb_gates_refuse_without_access_or_head_leak() {
    let f = Fixture::new(false);
    ok(
        &f.book,
        &["dimension", "add", "cost_center", "CC10", "--name", "Ops"],
    );
    f.post("sale-1", "1000", "4000", "100.00");
    ok(&f.book, &["draft", "new", "d1"]);
    ok(&f.book, &["scenario", "fork", "s1"]);
    let pin = head(&f.book);
    let pin_str = pin.to_string();
    // Advance HEAD beyond `pin` so coordinate leaks to HEAD are distinguishable.
    f.post("sale-2", "1000", "4000", "50.00");
    assert!(head(&f.book) > pin);

    let access_since = |since: i128| -> i128 {
        let log = ok(&f.book, &["access", "log", "--since", &since.to_string()]);
        integer(&log, "count")
    };
    let issue = |name: &str, extra: &[&str]| -> String {
        let path = f.dir.join(format!("{name}.token"));
        let path_str = path.to_str().unwrap().to_string();
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            name,
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "read",
            "--grant",
            "issue_capability",
            "--out",
            &path_str,
        ];
        args.extend_from_slice(extra);
        ok(&f.book, &args);
        path_str
    };
    let read_only = issue("w26-reader", &[]);
    let dry_run_producer = issue(
        "w26-dry-producer",
        &[
            "--op",
            "produce",
            "--grant",
            "produce",
            "--requires-dry-run",
        ],
    );
    let pinned_token = issue(
        "w26-pinned",
        &[
            "--op",
            "produce",
            "--grant",
            "produce",
            "--known-at-most",
            &pin_str,
        ],
    );
    let periods_token = issue("w26-periods", &["--period", "FY2026-P12"]);
    let accounts_token = issue("w26-accounts", &["--account", "1000"]);

    let run_in_dir = |args: &[&str]| -> (i32, Json) {
        let result = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&f.dir)
            .arg("--book")
            .arg(&f.book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .stdin(Stdio::null())
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(result.stdout).expect("UTF-8 stdout");
        let stderr = String::from_utf8_lossy(&result.stderr);
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "args={args:?}\n{stdout}\n{stderr}");
        fa_cli::verbs::registry()
            .expect("registry")
            .check_line(lines[0])
            .unwrap_or_else(|error| panic!("args={args:?}: {error}\n{stdout}\n{stderr}"));
        (
            result.status.code().unwrap_or(-1),
            json::parse(lines[0]).expect("robot line"),
        )
    };

    // 1. Pre-stamp refusal on scenario diff --request-out (missing produce),
    // dry-run producer across scenario diff / close dry-run (--draft & --run) /
    // case diff --statements / functional tb / dimensioned tb.
    let pre_stamp_cases: &[(&str, Vec<&str>, Option<&str>)] = &[
        (
            "scenario diff --request-out without produce",
            vec![
                "--token",
                read_only.as_str(),
                "scenario",
                "diff",
                "s1",
                "--period",
                "FY2026-P12",
                "--request-out",
                "req-no-produce.bin",
            ],
            Some("req-no-produce.bin"),
        ),
        (
            "scenario diff --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "scenario",
                "diff",
                "s1",
                "--period",
                "FY2026-P12",
                "--certify",
                "--certificate-out",
                "cert-scenario-dry.bin",
            ],
            Some("cert-scenario-dry.bin"),
        ),
        (
            "scenario diff --request-out dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "scenario",
                "diff",
                "s1",
                "--period",
                "FY2026-P12",
                "--request-out",
                "req-scenario-dry.bin",
            ],
            Some("req-scenario-dry.bin"),
        ),
        (
            "close dry-run --draft --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "close",
                "dry-run",
                "--draft",
                "d1",
                "--period",
                "FY2026-P12",
                "--certify",
                "--certificate-out",
                "cert-draft-dry.bin",
            ],
            Some("cert-draft-dry.bin"),
        ),
        (
            "close dry-run --run --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "close",
                "dry-run",
                "--run",
                "missing-run",
                "--certify",
                "--certificate-out",
                "cert-run-dry.bin",
            ],
            Some("cert-run-dry.bin"),
        ),
        (
            "case diff --statements --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "case",
                "diff",
                "1",
                "--statements",
                "--certify",
            ],
            None,
        ),
        (
            "tb --functional --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
                "--certify",
                "--certificate-out",
                "cert-func-dry.bin",
            ],
            Some("cert-func-dry.bin"),
        ),
        (
            "tb --dimension --certify dry-run",
            vec![
                "--token",
                dry_run_producer.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
                "--certify",
                "--certificate-out",
                "cert-dim-dry.bin",
            ],
            Some("cert-dim-dry.bin"),
        ),
        (
            "tb --functional pinned HEAD",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
            ],
            None,
        ),
        (
            "tb --functional periods caveat",
            vec![
                "--token",
                periods_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
            ],
            None,
        ),
        (
            "tb --functional accounts caveat",
            vec![
                "--token",
                accounts_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
            ],
            None,
        ),
        (
            "tb --functional pinned --certify",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
                "--as-known-at",
                pin_str.as_str(),
                "--certify",
            ],
            None,
        ),
        (
            "tb --dimension pinned HEAD",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
            ],
            None,
        ),
        (
            "tb --dimension periods caveat",
            vec![
                "--token",
                periods_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
            ],
            None,
        ),
        (
            "tb --dimension accounts caveat",
            vec![
                "--token",
                accounts_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
            ],
            None,
        ),
        (
            "tb --dimension pinned --certify",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
                "--as-known-at",
                pin_str.as_str(),
                "--certify",
            ],
            None,
        ),
    ];
    for (label, argv, out_file) in pre_stamp_cases {
        let before = head(&f.book);
        let (code, err) = run_in_dir(argv);
        assert_eq!(code, 7, "{label}: {}", err.render());
        assert_eq!(
            err.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            err.render()
        );
        assert_eq!(
            access_since(before),
            0,
            "{label} committed spurious AccessEvent"
        );
        if let Some(name) = out_file {
            assert!(
                !f.dir.join(name).exists(),
                "{label} created output file {name} on refusal"
            );
        }
    }

    // 2. Pinned `close dry-run --draft MISSING --as-known-at <pin>` keeps coordinate pinned.
    let (code, missing_draft) = run_in_dir(&[
        "--token",
        &pinned_token,
        "close",
        "dry-run",
        "--draft",
        "missing-draft",
        "--period",
        "FY2026-P12",
        "--as-known-at",
        &pin_str,
    ]);
    assert_ne!(code, 0, "{}", missing_draft.render());
    assert_eq!(
        integer(missing_draft.get("coordinate").unwrap(), "known_at"),
        pin,
        "pinned missing-draft error leaked HEAD: {}",
        missing_draft.render()
    );

    // 3. Pinned plain `tb --functional --as-known-at <pin>` and
    // `tb --dimension cost_center=CC10 --as-known-at <pin>` succeed with pinned coordinate.
    for (label, argv) in [
        (
            "pinned functional tb",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--functional",
                "--as-known-at",
                pin_str.as_str(),
            ],
        ),
        (
            "pinned dimensioned tb",
            vec![
                "--token",
                pinned_token.as_str(),
                "tb",
                "--period",
                "FY2026-P12",
                "--dimension",
                "cost_center=CC10",
                "--as-known-at",
                pin_str.as_str(),
            ],
        ),
    ] {
        let (code, ok_res) = run_in_dir(&argv);
        assert_eq!(code, 0, "{label}: {}", ok_res.render());
        assert_eq!(
            integer(ok_res.get("coordinate").unwrap(), "known_at"),
            pin,
            "{label} coordinate must stay pinned: {}",
            ok_res.render()
        );
    }
}

#[test]
fn verify_close_commits_access_before_observation_and_refuses_future_prefix() {
    let f = Fixture::new(true);
    f.post("open-revenue", "1000", "4000", "250.00");
    let token_path = f.dir.join("close-verifier.token");
    let token_str = token_path.to_str().unwrap().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "close-verifier",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "verify",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "verify",
            "--out",
            &token_str,
        ],
    );

    // Explicit head + 1 refuses before committing an AccessEvent rather than
    // accepting the AccessEvent's own sequence.
    let before_future = head(&f.book);
    let future_seq = (before_future + 1).to_string();
    let (code, denied_future) = run(
        &f.book,
        &[
            "--token",
            &token_str,
            "verify",
            "close",
            "FY2026",
            "--as-known-at",
            &future_seq,
        ],
    );
    assert_eq!(code, 2, "{}", denied_future.render());
    assert!(
        text(&denied_future, "message").contains("outside this book's recorded history"),
        "{}",
        denied_future.render()
    );
    assert!(
        matches!(denied_future.get("coordinate"), None | Some(Json::Null)),
        "{}",
        denied_future.render()
    );
    assert!(
        matches!(denied_future.get("book"), None | Some(Json::Null)),
        "{}",
        denied_future.render()
    );
    assert_eq!(head(&f.book), before_future);

    // An admitted verify close that returns exit 8 (unclosed nominal balances)
    // must still have committed its AccessEvent before observing balances.
    let (code, unclosed) = run(
        &f.book,
        &["--token", &token_str, "verify", "close", "FY2026"],
    );
    assert_eq!(code, 8, "{}", unclosed.render());
    assert_eq!(head(&f.book), before_future + 1);
    let log = ok(
        &f.book,
        &["access", "log", "--since", &before_future.to_string()],
    );
    assert_eq!(integer(&log, "count"), 1, "{}", log.render());
    assert_eq!(
        integer(unclosed.get("coordinate").unwrap(), "known_at"),
        before_future + 1,
        "{}",
        unclosed.render()
    );
}
