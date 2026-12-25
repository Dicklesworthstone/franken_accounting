//! Cost-center allocation through separate CLI processes and reopened books.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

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

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .expect("run allocation CLI");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}\n{stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .unwrap()
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("args={args:?}: {error}\n{stdout}\n{stderr}"));
    let event = json::parse(lines[0]).unwrap();
    let code = output.status.code().unwrap_or(-1);
    assert_eq!(
        text(&event, "event") == "error",
        code != 0,
        "{stdout}\n{stderr}"
    );
    (code, event)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, event) = run(book, args);
    assert_eq!(code, 0, "args={args:?}: {}", event.render());
    event
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write(dir: &Path, name: &str, bytes: impl AsRef<[u8]>) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path.display().to_string()
}

fn new_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let candidate = std::env::temp_dir().join(format!(
            "fa-allocation-dimensions-{}-{n}",
            std::process::id()
        ));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create {}: {error}", candidate.display()),
        }
    }
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    dimensions: BTreeMap<String, (i128, String)>,
}

impl Fixture {
    fn new() -> Self {
        let dir = new_dir();
        let book = dir.join("book");
        ok(
            &book,
            &["book", "create", "--name", "Department allocation"],
        );
        let chart = write(
            &dir,
            "chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
        );
        ok(&book, &["chart", "import", &chart]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P03"]);
        let mut dimensions = BTreeMap::new();
        for name in ["SHARED", "ENG", "SALES"] {
            let recorded = ok(
                &book,
                &["dimension", "add", "cost_center", name, "--name", name],
            );
            let value = get(&recorded, "value");
            dimensions.insert(
                name.to_string(),
                (
                    integer(value, "dimension_id"),
                    text(value, "vid").to_string(),
                ),
            );
        }
        ok(&book, &["dimension", "require", "cost_center", "6100"]);
        let bill = write(&dir, "rent.txt", "March rent bill: 100.00 USD");
        let evidence = ok(
            &book,
            &[
                "document",
                "add",
                &bill,
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let seed = write(
            &dir,
            "seed.json",
            r#"{"effective_date":"2026-03-05","idempotency_key":"shared-rent","legs":[{"side":"debit","account":"6100","amount":"100.00 USD","dimensions":{"cost_center":"SHARED"}},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
        );
        ok(
            &book,
            &[
                "post",
                "--intent",
                &seed,
                "--evidence",
                text(&evidence, "oid"),
            ],
        );
        Self {
            dir,
            book,
            dimensions,
        }
    }

    fn head(&self) -> i128 {
        integer(
            get(&ok(&self.book, &["book", "info"]), "coordinate"),
            "known_at",
        )
    }

    fn allocation(&self, key: &str, source: &str, method: &str, targets: &str) -> String {
        write(
            &self.dir,
            &format!("{key}.json"),
            format!(
                r#"{{"source":"6100","dimensions":{{"cost_center":"SHARED"}},"effective_date":"2026-03-10","idempotency_key":"{key}","description":"Allocate shared rent",{source},{method},"targets":{targets}}}"#
            ),
        )
    }

    fn review(&self, key: &str, intent: &str) -> (Json, String) {
        let path = self.dir.join(format!("{key}.review")).display().to_string();
        let before = self.head();
        let event = ok(
            &self.book,
            &["allocate", "--intent", intent, "--review-out", &path],
        );
        assert_eq!(self.head(), before, "review must publish nothing");
        (event, path)
    }

    fn import_driver(&self, review_path: &str, key: &str) {
        let review = fa::AllocationReview::decode(&std::fs::read(review_path).unwrap()).unwrap();
        let path = write(
            &self.dir,
            &format!("{key}.basis"),
            review.posting().basis_bytes().unwrap(),
        );
        self.upload_driver(&path);
    }

    fn upload_driver(&self, path: &str) -> Json {
        ok(
            &self.book,
            &[
                "document",
                "add",
                path,
                "--kind",
                "Workpaper",
                "--grade",
                "HumanUpload",
            ],
        )
    }

    fn assert_dimensions(&self, leg: &Json, value: &str) {
        let dimensions = get(leg, "dimensions").as_arr().unwrap();
        assert_eq!(dimensions.len(), 1);
        assert_eq!(
            integer(&dimensions[0], "dimension"),
            self.dimensions[value].0
        );
        assert_eq!(text(&dimensions[0], "value"), self.dimensions[value].1);
    }

    fn assert_cell(&self, value: &str, debits: &str, credits: &str) {
        let selector = format!("cost_center={value}");
        let tb = ok(
            &self.book,
            &["tb", "--period", "FY2026-P03", "--dimension", &selector],
        );
        let row = get(&tb, "rows")
            .as_arr()
            .unwrap()
            .iter()
            .find(|row| text(row, "code") == "6100")
            .expect("rent account in selected dimension");
        assert_eq!(text(row, "debits"), debits);
        assert_eq!(text(row, "credits"), credits);
    }
}

const TARGETS: &str = r#"[{"account":"6100","weight":3,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":2,"dimensions":{"cost_center":"SALES"}}]"#;

#[test]
fn staged_allocation_review_rehearses_and_promotes_exact_effects() {
    let f = Fixture::new();
    let intent = f.allocation(
        "staged-rent",
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let (review, path) = f.review("staged-rent", &intent);
    f.import_driver(&path, "staged-rent");
    let draft = "march-rent-allocation";
    ok(&f.book, &["draft", "new", draft]);
    let request = [
        "allocate",
        "--review",
        &path,
        "--digest",
        text(&review, "review_digest"),
        "--draft",
        draft,
    ];
    let before_plan = f.head();
    let mut invalid = request;
    let wrong_digest = "0".repeat(64);
    invalid[4] = &wrong_digest;
    assert_eq!(run(&f.book, &invalid).0, 6);
    assert_eq!(f.head(), before_plan);

    let staged = ok(&f.book, &request);
    assert_eq!(text(&staged, "event"), "draft_planned");
    assert_eq!(
        text(&staged, "proposal_digest"),
        text(&review, "proposal_digest")
    );
    assert_eq!(f.head(), before_plan + 1);
    let retry = ok(&f.book, &request);
    assert_eq!(
        text(&retry, "control_entry"),
        text(&staged, "control_entry")
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(f.head(), before_plan + 1);

    let another = f.allocation(
        "second-rent",
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let (other_review, other_path) = f.review("second-rent", &another);
    let (exit, refusal) = run(
        &f.book,
        &[
            "allocate",
            "--review",
            &other_path,
            "--digest",
            text(&other_review, "review_digest"),
            "--draft",
            draft,
        ],
    );
    assert_eq!(exit, 2, "{}", refusal.render());
    assert!(refusal.render().contains("cannot join a batch"));
    assert_eq!(f.head(), before_plan + 1);

    let at = f.head().to_string();
    let rehearsed = ok(
        &f.book,
        &[
            "close",
            "dry-run",
            "--include-recurring",
            "--period",
            "FY2026-P03",
            "--staged-draft",
            draft,
            "--as-known-at",
            &at,
        ],
    );
    let drafts = get(&rehearsed, "drafts").as_arr().unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!(text(&drafts[0], "name"), draft);
    let effects = get(&drafts[0], "effects").as_arr().unwrap();
    assert_eq!(effects.len(), 1);
    assert_eq!(text(&effects[0], "entry"), text(&staged, "entry"));
    assert_eq!(f.head(), before_plan + 1);
    f.assert_cell("SHARED", "100.00 USD", "0.00 USD");

    assert_eq!(
        run(&f.book, &["draft", "promote", draft, "--yes"]).0,
        7,
        "the preparer cannot promote their own draft"
    );
    assert_eq!(f.head(), before_plan + 1);
    ok(
        &f.book,
        &["draft", "promote", draft, "--as", "controller", "--yes"],
    );
    f.assert_cell("SHARED", "100.00 USD", "100.00 USD");
    f.assert_cell("ENG", "60.00 USD", "0.00 USD");
    f.assert_cell("SALES", "40.00 USD", "0.00 USD");
    let afterward = f.head();
    let retry_after_promotion = ok(&f.book, &request);
    assert_eq!(
        text(&retry_after_promotion, "control_entry"),
        text(&staged, "control_entry")
    );
    assert_eq!(f.head(), afterward);
}

#[test]
fn allocation_dry_run_does_not_publish_the_driver_and_commit_reuses_the_exact_plan() {
    for source in [
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""source_period":"FY2026-P03","unit":"USD""#,
    ] {
        let f = Fixture::new();
        let intent = f.allocation(
            "rent-atomic",
            source,
            r#""method":"largest_remainder""#,
            TARGETS,
        );
        let (review, path) = f.review("rent-atomic", &intent);
        let driver = text(&review, "driver_document_oid");
        let digest = text(&review, "review_digest");
        let approval = ok(
            &f.book,
            &[
                "allocate",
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
        let before = f.head();
        let plan_path = f.dir.join("rent-atomic.plan");
        let plan_file = plan_path.to_str().unwrap();
        ok(
            &f.book,
            &[
                "allocate",
                "--review",
                &path,
                "--digest",
                digest,
                "--approval",
                text(&approval, "approval_vid"),
                "--dry-run",
                "--plan-out",
                plan_file,
            ],
        );
        let plan = fa::PostPlan::decode(&std::fs::read(&plan_path).unwrap()).unwrap();
        assert!(plan.intent().stages_allocation_driver());
        assert_eq!(f.head(), before);
        let inventory = || ok(&f.book, &["document", "list", "--kind", "Workpaper"]);
        assert!(get(&inventory(), "documents").as_arr().unwrap().is_empty());
        f.assert_cell("SHARED", "100.00 USD", "0.00 USD");

        let commit = ["commit", "--plan", plan_file, "--grant", "read"];
        let recorded = ok(&f.book, &commit);
        assert_eq!(f.head(), before + 1);
        let found = inventory();
        let documents = get(&found, "documents").as_arr().unwrap();
        assert_eq!(documents.len(), 1);
        assert_eq!(text(&documents[0], "oid"), driver);
        assert_eq!(integer(&documents[0], "recorded_at"), before + 1);
        let custody = ok(&f.book, &["document", "custody", driver]);
        let receipts = get(&custody, "events").as_arr().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(integer(&receipts[0], "recorded_at"), before + 1);

        let retry = ok(&f.book, &commit);
        assert_eq!(text(&recorded, "vid"), text(&retry, "vid"));
        assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
        assert_eq!(f.head(), before + 1);
        f.assert_cell("SHARED", "100.00 USD", "100.00 USD");
        f.assert_cell("ENG", "60.00 USD", "0.00 USD");
        f.assert_cell("SALES", "40.00 USD", "0.00 USD");
    }
}

#[test]
fn refused_allocation_dry_run_leaves_no_driver_workpaper() {
    let f = Fixture::new();
    let intent = write(
        &f.dir,
        "missing-period.json",
        format!(
            r#"{{"source":"6100","dimensions":{{"cost_center":"SHARED"}},"effective_date":"2027-03-10","idempotency_key":"missing-period","total":"100.00 USD","source_side":"credit","targets":{TARGETS}}}"#,
        ),
    );
    let before = f.head();
    let (exit, refused) = run(&f.book, &["allocate", "--intent", &intent, "--dry-run"]);
    assert_eq!(exit, 7, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-021");
    assert_eq!(f.head(), before);
    let inventory = ok(&f.book, &["document", "list", "--kind", "Workpaper"]);
    assert!(get(&inventory, "documents").as_arr().unwrap().is_empty());
}

#[test]
fn two_key_allocation_preserves_exact_values_through_review_approval_and_posting() {
    let f = Fixture::new();
    let targets = r#"[{"account":"6100","basis":1,"value":10,"dimensions":{"cost_center":"ENG"}},{"account":"6100","basis":"1","value":"340282366920938463463374607431768211455","dimensions":{"cost_center":"SALES"}}]"#;
    let intent = f.allocation(
        "two-key-rent",
        r#""total":"99.99 USD","source_side":"credit""#,
        r#""method":"by_units_then_value""#,
        targets,
    );
    let (review, path) = f.review("two-key", &intent);
    assert_eq!(text(&review, "method"), "by_units_then_value");
    let basis = get(&review, "two_key_basis").as_arr().unwrap();
    assert_eq!(basis.len(), 2);
    assert_eq!(text(&basis[0], "quantity"), "1");
    assert_eq!(text(&basis[0], "value"), "10");
    assert_eq!(text(&basis[1], "value"), u128::MAX.to_string());
    let legs = get(&review, "legs").as_arr().unwrap();
    assert_eq!(legs.len(), 3);
    assert_eq!(text(&legs[1], "amount"), "49.99 USD");
    assert_eq!(text(&legs[2], "amount"), "50.00 USD");
    f.assert_dimensions(&legs[1], "ENG");
    f.assert_dimensions(&legs[2], "SALES");
    let retained = fa::AllocationReview::decode(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        retained.posting().request.method,
        fa::AllocationMethod::ByUnitsThenValue {
            values: vec![10, u128::MAX],
        }
    );
    for (row, target) in basis.iter().zip(&retained.posting().request.targets) {
        assert_eq!(text(row, "target_id"), format!("{:032x}", target.id));
        assert_eq!(target.basis, 1);
    }
    f.import_driver(&path, "two-key");
    let approved = ok(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    let plan_path = f.dir.join("two-key.plan").display().to_string();
    ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--approval",
            text(&approved, "approval_vid"),
            "--dry-run",
            "--plan-out",
            &plan_path,
        ],
    );
    let before = f.head();
    let posted = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    let retry = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    assert_eq!(text(&posted, "vid"), text(&retry, "vid"));
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(f.head(), before + 1);
    f.assert_cell("SHARED", "100.00 USD", "99.99 USD");
    f.assert_cell("ENG", "49.99 USD", "0.00 USD");
    f.assert_cell("SALES", "50.00 USD", "0.00 USD");
}

#[test]
fn incomplete_or_noninteger_two_key_inputs_refuse_before_publication() {
    let f = Fixture::new();
    for (index, keys) in [
        r#""basis":1"#,
        r#""value":10"#,
        r#""basis":-1,"value":10"#,
        r#""basis":1,"value":-1"#,
        r#""basis":1,"value":0.25"#,
        r#""basis":"1.00 USD","value":10"#,
        r#""basis":1,"value":"10 USD""#,
        r#""basis":1,"value":"340282366920938463463374607431768211456""#,
        r#""basis":1,"value":true"#,
        r#""basis":0,"value":100"#,
        r#""weight":1,"value":10"#,
        r#""basis":1,"cap":1,"value":10"#,
    ]
    .into_iter()
    .enumerate()
    {
        let targets =
            format!(r#"[{{"account":"6100","dimensions":{{"cost_center":"ENG"}},{keys}}}]"#);
        let intent = f.allocation(
            &format!("invalid-two-key-{index}"),
            r#""total":"1.00 USD","source_side":"credit""#,
            r#""method":"ByUnitsThenValue""#,
            &targets,
        );
        for mode in [Some("--review-only"), None] {
            let mut args = vec!["allocate", "--intent", intent.as_str()];
            args.extend(mode);
            let before = f.head();
            let (code, refusal) = run(&f.book, &args);
            assert_ne!(code, 0, "{}", refusal.render());
            assert_eq!(f.head(), before, "invalid basis must not import its driver");
        }
    }
    let intent = f.allocation(
        "ignored-secondary-value",
        r#""total":"1.00 USD","source_side":"credit""#,
        r#""method":"largest_remainder""#,
        r#"[{"account":"6100","basis":1,"value":10,"dimensions":{"cost_center":"ENG"}}]"#,
    );
    let before = f.head();
    let (code, _) = run(&f.book, &["allocate", "--intent", &intent]);
    assert_ne!(code, 0, "a secondary key must never be silently ignored");
    assert_eq!(f.head(), before);
}

#[test]
fn tiered_allocation_reviews_posts_and_retries_the_exact_progressive_schedule() {
    let f = Fixture::new();
    let targets = r#"[{"account":"6100","dimensions":{"cost_center":"ENG"}},{"account":"6100","dimensions":{"cost_center":"SALES"}}]"#;
    let intent = f.allocation(
        "progressive-rent",
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""method":"tiered","brackets":[{"upper_bound":"40.00 USD","weights":[9,1]},{"upper_bound":"80.00 USD","weights":[8,2]},{"upper_bound":"unbounded","weights":[7,3]}]"#,
        targets,
    );
    let (review, path) = f.review("tiered", &intent);
    assert_eq!(text(&review, "method"), "tiered");
    let legs = get(&review, "legs").as_arr().unwrap();
    assert_eq!(legs.len(), 3);
    for (leg, cell, amount) in [
        (&legs[0], "SHARED", "100.00 USD"),
        (&legs[1], "ENG", "82.00 USD"),
        (&legs[2], "SALES", "18.00 USD"),
    ] {
        assert_eq!(text(leg, "amount"), amount);
        f.assert_dimensions(leg, cell);
    }
    let retained = fa::AllocationReview::decode(&std::fs::read(&path).unwrap()).unwrap();
    let fa::AllocationMethod::Tiered { brackets } = &retained.posting().request.method else {
        panic!("review must retain its complete progressive schedule")
    };
    assert_eq!(brackets.len(), 3);
    assert_eq!(brackets[0].upper_bound, 4_000);
    assert_eq!(brackets[2].upper_bound, u128::MAX);
    assert_eq!(brackets[1].weights, [8, 2]);
    f.import_driver(&path, "tiered");
    let approved = ok(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    let plan_path = f.dir.join("tiered.plan").display().to_string();
    ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--approval",
            text(&approved, "approval_vid"),
            "--dry-run",
            "--plan-out",
            &plan_path,
        ],
    );
    let before = f.head();
    let posted = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    assert_eq!(f.head(), before + 1);
    let retry = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    assert_eq!(text(&posted, "vid"), text(&retry, "vid"));
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(f.head(), before + 1);
    f.assert_cell("SHARED", "100.00 USD", "100.00 USD");
    f.assert_cell("ENG", "82.00 USD", "0.00 USD");
    f.assert_cell("SALES", "18.00 USD", "0.00 USD");
}

#[test]
fn malformed_tiered_schedules_refuse_before_publishing_a_driver_or_entry() {
    let f = Fixture::new();
    let targets = r#"[{"account":"6100","dimensions":{"cost_center":"ENG"}},{"account":"6100","dimensions":{"cost_center":"SALES"}}]"#;
    for (index, method) in [
        r#""method":"tiered""#,
        r#""method":"tiered","brackets":[]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"unbounded","weights":[1]}]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"unbounded","weights":[0,0]}]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"unbounded","weights":[1,1],"rate":25}]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"40.00 EUR","weights":[1,1]}]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"40.00 USD","weights":[1,1]},{"upper_bound":"40.00 USD","weights":[2,1]}]"#,
        r#""method":"tiered","brackets":[{"upper_bound":"99.99 USD","weights":[1,1]}]"#,
        r#""method":"equal_split","brackets":[{"upper_bound":"unbounded","weights":[1,1]}]"#,
    ].into_iter().enumerate() {
        let intent = f.allocation(&format!("bad-tier-{index}"), r#""total":"100.00 USD","source_side":"credit""#, method, targets);
        for mode in [Some("--review-only"), None] {
            let mut args = vec!["allocate", "--intent", intent.as_str()];
            args.extend(mode);
            let head = f.head();
            let (code, refusal) = run(&f.book, &args);
            assert_ne!(code, 0, "{}", refusal.render());
            assert_eq!(f.head(), head, "an invalid schedule must not import its driver");
        }
    }
}

#[test]
fn refused_allocation_restore_does_not_retain_an_unreviewed_driver() {
    let f = Fixture::new();
    for (kind, source) in [
        ("explicit", r#""total":"100.00 USD","source_side":"credit""#),
        ("balance", r#""source_period":"FY2026-P03","unit":"USD""#),
    ] {
        let intent = f.allocation(kind, source, r#""method":"largest_remainder""#, TARGETS);
        let (review, path) = f.review(kind, &intent);
        let before = f.head();
        let wrong_digest = "a1".repeat(32);
        let (exit, refused) = run(
            &f.book,
            &[
                "allocate",
                "--review",
                &path,
                "--digest",
                &wrong_digest,
                "--dry-run",
            ],
        );
        assert_eq!(exit, 6, "{}", refused.render());
        assert_eq!(
            f.head(),
            before,
            "a different digest must not publish the driver"
        );
        let (exit, refused) = run(
            &f.book,
            &[
                "allocate",
                "--review",
                &path,
                "--digest",
                text(&review, "review_digest"),
                "--dry-run",
                "--as",
                "other-preparer",
            ],
        );
        assert_eq!(exit, 7, "{}", refused.render());
        assert_eq!(
            f.head(),
            before,
            "a different planner must not publish the driver"
        );
    }
}

#[test]
fn dimensional_allocation_review_approval_plan_and_exact_retry_preserve_destination_cells() {
    let f = Fixture::new();
    let intent = f.allocation(
        "rent-explicit",
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let (review, path) = f.review("explicit", &intent);
    let legs = get(&review, "legs").as_arr().unwrap();
    assert_eq!(legs.len(), 3);
    for (leg, value, amount) in [
        (&legs[0], "SHARED", "100.00 USD"),
        (&legs[1], "ENG", "60.00 USD"),
        (&legs[2], "SALES", "40.00 USD"),
    ] {
        assert_eq!(text(leg, "account"), "6100");
        assert_eq!(text(leg, "amount"), amount);
        f.assert_dimensions(leg, value);
    }
    let approved = ok(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );

    // Preserve the original key and private-field seals, changing only the
    // destination dimensions and their necessarily changed driver binding.
    let original = fa::AllocationReview::decode(&std::fs::read(&path).unwrap()).unwrap();
    let mut posting = original.posting().clone();
    let first = posting.target_cells[0].dimensions.clone();
    posting.target_cells[0].dimensions = posting.target_cells[1].dimensions.clone();
    posting.target_cells[1].dimensions = first;
    for (target, cell) in posting
        .request
        .targets
        .iter_mut()
        .zip(&posting.target_cells)
    {
        target.id = cell.identity().unwrap();
    }
    let mut template = original.proposal().clone();
    let old_driver = original
        .posting()
        .driver_evidence(template.book_id)
        .unwrap();
    template.evidence.retain(|evidence| *evidence != old_driver);
    template
        .evidence
        .push(posting.driver_evidence(template.book_id).unwrap());
    template.evidence.sort_unstable();
    template.legs.clear();
    template.unit_totals.clear();
    template.extensions.clear();
    let changed = fa::AllocationReview::new(posting, template).unwrap();
    assert_eq!(
        changed.proposal().description,
        original.proposal().description
    );
    assert_eq!(
        changed.proposal().idempotency_key,
        original.proposal().idempotency_key
    );
    assert_ne!(
        changed.proposal_digest().unwrap(),
        original.proposal_digest().unwrap()
    );
    let changed_path = write(&f.dir, "swapped.review", changed.canonical_bytes().unwrap());
    let changed_digest = hex(&changed.digest().unwrap());
    f.import_driver(&changed_path, "swapped");
    let before = f.head();
    let (code, refusal) = run(
        &f.book,
        &[
            "allocate",
            "--review",
            &changed_path,
            "--digest",
            &changed_digest,
            "--approval",
            text(&approved, "approval_vid"),
            "--dry-run",
        ],
    );
    assert_ne!(code, 0, "{}", refusal.render());
    assert_eq!(f.head(), before);
    f.assert_cell("SHARED", "100.00 USD", "0.00 USD");

    let plan_path = f.dir.join("allocation.plan").display().to_string();
    let plan = ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--approval",
            text(&approved, "approval_vid"),
            "--dry-run",
            "--plan-out",
            &plan_path,
        ],
    );
    assert!(
        get(&plan, "next_actions")
            .render()
            .contains("--grant 'read'"),
        "allocation commit guidance must preserve its read/post capability"
    );
    let planned_legs = get(&plan, "legs").as_arr().unwrap();
    f.assert_dimensions(&planned_legs[1], "ENG");
    f.assert_dimensions(&planned_legs[2], "SALES");
    let before = f.head();
    let committed = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    assert_eq!(f.head(), before + 1);
    let retry = ok(
        &f.book,
        &["commit", "--plan", &plan_path, "--grant", "read"],
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(text(&retry, "vid"), text(&committed, "vid"));
    assert_eq!(f.head(), before + 1);
    f.assert_cell("SHARED", "100.00 USD", "100.00 USD");
    f.assert_cell("ENG", "60.00 USD", "0.00 USD");
    f.assert_cell("SALES", "40.00 USD", "0.00 USD");
}

#[test]
fn allocation_export_refuses_unusable_workpaper_destination_before_writing_review() {
    let f = Fixture::new();
    let intent = f.allocation(
        "paired-review-exports",
        r#""source_period":"FY2026-P03","unit":"USD""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let reviews = f.dir.join("reviews");
    std::fs::create_dir(&reviews).unwrap();
    let review = reviews.join("allocation.review");
    let review_arg = review.to_str().unwrap();
    let occupied = write(&f.dir, "occupied.basis", b"existing Workpaper");
    let alias = format!("{}/./allocation.review", reviews.display());
    let upper_directory = f.dir.join("REVIEWS");
    let case_alias = if upper_directory.is_dir() {
        upper_directory
    } else {
        reviews
    }
    .join("ALLOCATION.REVIEW");
    let missing = f.dir.join("missing/driver.basis");
    let prefix = f.head();
    let args = ["allocate", "--intent", &intent, "--review-out", review_arg];

    for (destination, problem) in [
        (occupied.as_str(), "already exists"),
        (alias.as_str(), "same file"),
        (case_alias.to_str().unwrap(), "differ only by ASCII case"),
        (missing.to_str().unwrap(), "output directory"),
    ] {
        let (exit, event) = run(
            &f.book,
            &[args.as_slice(), &["--workpaper-out", destination]].concat(),
        );
        assert_eq!(exit, 2, "{}", event.render());
        assert!(
            text(&event, "message").contains(problem),
            "{}",
            event.render()
        );
        assert!(!review.exists(), "refusal created {}", review.display());
        assert!(!case_alias.exists());
        assert_eq!(f.head(), prefix);
    }
    assert_eq!(std::fs::read(&occupied).unwrap(), b"existing Workpaper");

    let workpapers = f.dir.join("workpapers");
    std::fs::create_dir(&workpapers).unwrap();
    let driver = workpapers.join("ALLOCATION.REVIEW");
    let exported = ok(
        &f.book,
        &[
            args.as_slice(),
            &["--workpaper-out", driver.to_str().unwrap()],
        ]
        .concat(),
    );
    assert_eq!(text(&exported, "event"), "allocation_reviewed");
    assert!(std::fs::metadata(review).unwrap().len() > 0);
    assert!(std::fs::metadata(driver).unwrap().len() > 0);
    assert_eq!(f.head(), prefix);
}

#[test]
fn staged_balance_allocation_review_refuses_changed_source() {
    let f = Fixture::new();
    let intent = f.allocation(
        "balance-draft-rent",
        r#""source_period":"FY2026-P03","unit":"USD""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let path = f.dir.join("balance-draft.review").display().to_string();
    let driver_path = f.dir.join("balance-draft.basis").display().to_string();
    let before_review = f.head();
    let review = ok(
        &f.book,
        &[
            "allocate",
            "--intent",
            &intent,
            "--review-out",
            &path,
            "--workpaper-out",
            &driver_path,
        ],
    );
    assert_eq!(f.head(), before_review, "review exports files only");
    assert_eq!(text(&review, "total"), "100.00 USD");
    let restore = [
        "allocate",
        "--review",
        &path,
        "--digest",
        text(&review, "review_digest"),
    ];
    let before_preview = f.head();
    ok(&f.book, &[restore.as_slice(), &["--dry-run"]].concat());
    assert_eq!(f.head(), before_preview);
    let driver = f.upload_driver(&driver_path);
    assert_eq!(text(&driver, "oid"), text(&review, "driver_document_oid"));
    let draft = "balance-allocation";
    ok(&f.book, &["draft", "new", draft]);
    let stage = [restore.as_slice(), &["--draft", draft]].concat();
    let staged = ok(&f.book, &stage);
    assert_eq!(
        text(&staged, "proposal_digest"),
        text(&review, "proposal_digest")
    );
    let staged_head = f.head();
    let retry = ok(&f.book, &stage);
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        text(&retry, "control_entry"),
        text(&staged, "control_entry")
    );
    assert_eq!(f.head(), staged_head);

    let evidence_file = write(&f.dir, "adjustments.txt", "March rent movements");
    let evidence = ok(
        &f.book,
        &[
            "document",
            "add",
            &evidence_file,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(&evidence, "oid");
    let movement = |key, dimension, source_side, cash_side| {
        write(
            &f.dir,
            &format!("{key}.json"),
            format!(
                r#"{{"effective_date":"2026-03-16","idempotency_key":"{key}","legs":[{{"side":"{source_side}","account":"6100","amount":"1.00 USD","dimensions":{{"cost_center":"{dimension}"}}}},{{"side":"{cash_side}","account":"1000","amount":"1.00 USD"}}]}}"#
            ),
        )
    };
    let unrelated = movement("other-cost-cell", "ENG", "debit", "credit");
    ok(
        &f.book,
        &["post", "--intent", &unrelated, "--evidence", evidence],
    );
    let debit = movement("same-net-in", "SHARED", "debit", "credit");
    let credit = movement("same-net-out", "SHARED", "credit", "debit");
    let earlier = "move-rent-first";
    ok(&f.book, &["draft", "new", earlier]);
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &debit,
            "--evidence",
            evidence,
            "--draft",
            earlier,
        ],
    );

    let forecast = |selection: &[&str]| {
        let at = f.head().to_string();
        run(
            &f.book,
            &[
                &[
                    "close",
                    "dry-run",
                    "--period",
                    "FY2026-P03",
                    "--include-recurring",
                    "--as-known-at",
                    &at,
                ],
                selection,
            ]
            .concat(),
        )
    };
    let before_scratch = f.head();
    let (exit, forecast_ok) = forecast(&["--staged-draft", draft]);
    assert_eq!(exit, 0, "{}", forecast_ok.render());
    let drafts = get(&forecast_ok, "drafts").as_arr().unwrap();
    assert_eq!(
        text(&get(&drafts[0], "effects").as_arr().unwrap()[0], "entry"),
        text(&staged, "entry")
    );
    let (exit, scratch_drift) = forecast(&["--staged-draft", earlier, "--staged-draft", draft]);
    assert_eq!(exit, 6, "{}", scratch_drift.render());
    assert!(
        scratch_drift
            .render()
            .contains("allocation source or reviewed instruction has changed")
    );
    assert_eq!(f.head(), before_scratch);
    f.assert_cell("SHARED", "100.00 USD", "0.00 USD");

    for posting in [&debit, &credit] {
        ok(
            &f.book,
            &["post", "--intent", posting, "--evidence", evidence],
        );
    }
    f.assert_cell("SHARED", "101.00 USD", "1.00 USD");
    let stale = "stale-allocation";
    ok(&f.book, &["draft", "new", stale]);
    let before_refusals = f.head();
    for (exit, refusal) in [
        forecast(&["--staged-draft", draft]),
        run(
            &f.book,
            &["draft", "promote", draft, "--as", "controller", "--yes"],
        ),
        run(&f.book, &[restore.as_slice(), &["--draft", stale]].concat()),
    ] {
        assert_eq!(exit, 6, "{}", refusal.render());
        assert!(
            refusal
                .render()
                .contains("allocation source or reviewed instruction has changed")
        );
        assert_eq!(f.head(), before_refusals);
    }

    let (fresh, fresh_path) = f.review("refreshed-balance", &intent);
    assert_eq!(text(&fresh, "total"), "100.00 USD");
    assert_ne!(
        text(&fresh, "source_digest"),
        text(&review, "source_digest")
    );
    ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &fresh_path,
            "--digest",
            text(&fresh, "review_digest"),
            "--draft",
            stale,
        ],
    );
    ok(
        &f.book,
        &["draft", "promote", stale, "--as", "controller", "--yes"],
    );
    f.assert_cell("SHARED", "101.00 USD", "101.00 USD");
    f.assert_cell("ENG", "61.00 USD", "0.00 USD");
    f.assert_cell("SALES", "40.00 USD", "0.00 USD");
}

#[test]
fn balance_derived_allocation_keeps_source_and_target_dimension_cells_separate() {
    let f = Fixture::new();
    let intent = f.allocation(
        "rent-balance",
        r#""source_period":"FY2026-P03","unit":"USD""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let (review, path) = f.review("balance", &intent);
    assert_eq!(text(&review, "kind"), "balance");
    assert_eq!(text(&review, "total"), "100.00 USD");
    let approved = ok(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.book, "controller"),
        ],
    );
    ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &path,
            "--digest",
            text(&review, "review_digest"),
            "--approval",
            text(&approved, "approval_vid"),
        ],
    );
    f.assert_cell("SHARED", "100.00 USD", "100.00 USD");
    f.assert_cell("ENG", "60.00 USD", "0.00 USD");
    f.assert_cell("SALES", "40.00 USD", "0.00 USD");
    // A subsequent balance allocation sees the now-zero source cell, not
    // the 100.00 USD retained in the account's other destination cells.
    let next = f.allocation(
        "rent-balance-again",
        r#""source_period":"FY2026-P03","unit":"USD""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let before = f.head();
    let (code, refused) = run(&f.book, &["allocate", "--intent", &next, "--review-only"]);
    assert_ne!(code, 0, "{}", refused.render());
    assert_eq!(f.head(), before);
}

/// fa-nkew: an allocation empties the balance it is computed from. Its repeat
/// is therefore computed from the state before its own entry, and answers
/// with that entry like every other posting command.
#[test]
fn an_exact_repeat_of_an_allocation_returns_the_recorded_entry() {
    const LAW: &str = r#""method":"largest_remainder""#;
    const BALANCE: &str = r#""source_period":"FY2026-P03","unit":"USD""#;
    const EXPLICIT: &str = r#""source_side":"credit","total":"30.00 USD""#;
    const APRIL: &str = r#""source_period":"FY2026-P04","unit":"USD""#;
    let f = Fixture::new();
    // April's rent is the same amount as March's.
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    let bill = write(&f.dir, "april.txt", "April rent bill: 100.00 USD");
    let bill = ["document", "add", &bill, "--kind", "Invoice"];
    let bill = ok(&f.book, &[&bill[..], &["--grade", "HumanUpload"]].concat());
    let rent = write(
        &f.dir,
        "april.json",
        r#"{"effective_date":"2026-04-05","idempotency_key":"april-rent","legs":[{"side":"debit","account":"6100","amount":"100.00 USD","dimensions":{"cost_center":"SHARED"}},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    );
    let post = ["post", "--intent", &rent, "--evidence", text(&bill, "oid")];
    ok(&f.book, &post);
    let mut commands = Vec::new();
    for (key, source) in [("rent-balance", BALANCE), ("rent-explicit", EXPLICIT)] {
        let intent = f.allocation(key, source, LAW, TARGETS);
        let (review, path) = f.review(key, &intent);
        let posted = ok(&f.book, &["allocate", "--intent", &intent]);
        assert_eq!(text(&posted, "event"), "posted");
        let digest = text(&review, "review_digest").to_string();
        commands.push((intent, path, digest, text(&posted, "vid").to_string()));
    }
    // The explicit allocation left the source at -30.00 USD: neither repeat
    // may follow from what the book holds now.
    f.assert_cell("SHARED", "100.00 USD", "130.00 USD");
    let before = f.head();
    let conflict = |args: &[&str], refusal: &str| {
        let (code, refused) = run(&f.book, args);
        assert_eq!(code, 6, "args={args:?}: {}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), refusal, "{args:?}");
        assert_eq!(f.head(), before, "{args:?}");
    };
    for (intent, path, digest, vid) in &commands {
        let fresh: [&str; 3] = ["allocate", "--intent", intent];
        let restored: [&str; 5] = ["allocate", "--review", path, "--digest", digest];
        for args in [&fresh[..], &restored[..]] {
            let again = ok(&f.book, args);
            assert_eq!(text(&again, "event"), "recorded", "{args:?}");
            assert_eq!(text(&again, "vid"), vid, "{args:?}");
            assert_eq!(f.head(), before, "{args:?} wrote something");
        }
        // A plan shows effects still to come, and there are none.
        conflict(&["allocate", "--intent", intent, "--dry-run"], "FA-REF-034");
    }
    // Another request under a recorded key is a conflict, whether or not the
    // book could have satisfied it, and also where its entry would have had
    // the same legs.
    let halves = r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":1,"dimensions":{"cost_center":"SALES"}}]"#;
    let empty = r#""source_period":"FY2026-P05","unit":"USD""#;
    for (key, source, targets) in [
        ("rent-balance", BALANCE, halves),
        ("rent-balance", empty, TARGETS),
        ("rent-balance", APRIL, TARGETS),
        ("rent-explicit", EXPLICIT, halves),
    ] {
        let changed = f.allocation(key, source, LAW, targets);
        conflict(&["allocate", "--intent", &changed], "FA-REF-032");
    }
    let april = f.allocation("rent-april", APRIL, LAW, TARGETS);
    let posted = ok(&f.book, &["allocate", "--intent", &april]);
    assert_eq!(text(&posted, "event"), "posted");
}

#[test]
fn dimensional_residual_recipient_is_explicit_and_target_dimensions_are_never_ignored() {
    let f = Fixture::new();
    let targets = r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":1,"dimensions":{"cost_center":"SALES"}}]"#;
    let ambiguous = f.allocation(
        "ambiguous-residual",
        r#""total":"0.01 USD","source_side":"credit""#,
        r#""method":"pro_rata","rounding":"HalfEven","recipient":"6100""#,
        targets,
    );
    let before = f.head();
    let (code, refused) = run(
        &f.book,
        &["allocate", "--intent", &ambiguous, "--review-only"],
    );
    assert_eq!(code, 2, "{}", refused.render());
    assert!(
        refused
            .render()
            .contains("exactly one declared target cell")
    );
    assert_eq!(f.head(), before);
    let explicit = f.allocation(
        "explicit-residual",
        r#""total":"0.01 USD","source_side":"credit""#,
        r#""method":"pro_rata","rounding":"HalfEven","recipient":{"account":"6100","dimensions":{"cost_center":"SALES"}}"#,
        targets,
    );
    let (review, _) = f.review("residual", &explicit);
    let legs = get(&review, "legs").as_arr().unwrap();
    assert_eq!(legs.len(), 2, "zero shares have no posting leg");
    assert_eq!(text(&legs[1], "amount"), "0.01 USD");
    f.assert_dimensions(&legs[1], "SALES");

    for (key, targets, expected_exit) in [
        (
            "malformed-dimensions",
            r#"[{"account":"6100","weight":1,"dimensions":"ENG"}]"#,
            2,
        ),
        (
            "duplicate-cell",
            r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}}]"#,
            2,
        ),
        (
            "source-cell",
            r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"SHARED"}}]"#,
            2,
        ),
    ] {
        let intent = f.allocation(
            key,
            r#""total":"1.00 USD","source_side":"credit""#,
            r#""method":"largest_remainder""#,
            targets,
        );
        let before = f.head();
        let (code, refused) = run(&f.book, &["allocate", "--intent", &intent, "--review-only"]);
        assert_eq!(code, expected_exit, "{}", refused.render());
        assert_eq!(f.head(), before);
    }
}

#[test]
fn zero_share_destinations_still_require_existing_and_mandatory_dimension_values() {
    let f = Fixture::new();
    for (key, targets, expected_exit, reason) in [
        (
            "zero-unknown-dimension",
            r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":0,"dimensions":{"cost_center":"UNDECLARED"}}]"#,
            2,
            "does not exist in this book",
        ),
        (
            "zero-missing-dimension",
            r#"[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":0,"dimensions":{}}]"#,
            3,
            "requires a cost_center value",
        ),
    ] {
        let intent = f.allocation(
            key,
            r#""total":"1.00 USD","source_side":"credit""#,
            r#""method":"largest_remainder""#,
            targets,
        );
        let (review, path) = f.review(key, &intent);
        assert_eq!(get(&review, "legs").as_arr().unwrap().len(), 2);
        let approved = ok(
            &f.book,
            &[
                "allocate",
                "approve",
                "--review",
                &path,
                "--digest",
                text(&review, "review_digest"),
                "--as",
                "controller",
                "--sign-key",
                &signing_key(&f.book, "controller"),
            ],
        );
        f.import_driver(&path, key);
        let before = f.head();
        let (code, refused) = run(
            &f.book,
            &[
                "allocate",
                "--review",
                &path,
                "--digest",
                text(&review, "review_digest"),
                "--approval",
                text(&approved, "approval_vid"),
                "--dry-run",
            ],
        );
        assert_eq!(code, expected_exit, "{}", refused.render());
        assert!(refused.render().contains(reason), "{}", refused.render());
        assert_eq!(f.head(), before);
        f.assert_cell("SHARED", "100.00 USD", "0.00 USD");
    }
}

/// fa-kae, fa-z46b: an unsigned review approval is refused (FA-REF-205)
/// before the reviewing controller has a signing key and after, and the
/// signed approval plans the reviewed allocation.
#[test]
fn a_keyed_controllers_review_approval_is_signed_and_plans_the_allocation() {
    let f = Fixture::new();
    let intent = f.allocation(
        "rent-signed",
        r#""total":"100.00 USD","source_side":"credit""#,
        r#""method":"largest_remainder""#,
        TARGETS,
    );
    let (review, path) = f.review("signed", &intent);
    let digest = text(&review, "review_digest").to_string();
    let before = f.head();
    let (code, refusal) = run(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            &digest,
            "--as",
            "controller",
        ],
    );
    assert_eq!(code, 7, "{}", refusal.render());
    let refusal = refusal.render();
    assert!(refusal.contains("FA-REF-205"), "{refusal}");
    assert!(refusal.contains("fa principal key new"), "{refusal}");
    assert_eq!(f.head(), before, "a refused approval writes nothing");
    let key = f.dir.join("controller.key").display().to_string();
    ok(&f.book, &["principal", "key", "new", "--out", &key]);
    let registered = ok(
        &f.book,
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &key,
            "--as",
            "controller",
        ],
    );
    assert_eq!(integer(&registered, "generation"), 0);
    let before = f.head();
    let (code, refusal) = run(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            &digest,
            "--as",
            "controller",
        ],
    );
    assert_eq!(code, 7, "{}", refusal.render());
    assert!(
        refusal.render().contains("FA-REF-205"),
        "{}",
        refusal.render()
    );
    assert_eq!(f.head(), before, "a refused approval writes nothing");
    let approved = ok(
        &f.book,
        &[
            "allocate",
            "approve",
            "--review",
            &path,
            "--digest",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &key,
        ],
    );
    let plan = ok(
        &f.book,
        &[
            "allocate",
            "--review",
            &path,
            "--digest",
            &digest,
            "--approval",
            text(&approved, "approval_vid"),
            "--dry-run",
        ],
    );
    let legs = get(&plan, "legs").as_arr().unwrap();
    assert_eq!(legs.len(), 3);
    f.assert_dimensions(&legs[1], "ENG");
    f.assert_dimensions(&legs[2], "SALES");
}

/// Policies survive process reopen, replace independently of required
/// dimensions, and leave earlier prefixes and historical reversals usable.
#[test]
fn account_dimension_constraints_enforce_exact_values_and_replay_history() {
    let f = Fixture::new();
    let document = write(
        &f.dir,
        "constraint-evidence.txt",
        "Dimension policy posting evidence",
    );
    let evidence = ok(
        &f.book,
        &[
            "document",
            "add",
            &document,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let post = |key: &str, dimensions: &str| {
        let intent = write(
            &f.dir,
            &format!("{key}.json"),
            format!(
                r#"{{"effective_date":"2026-03-12","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6100","amount":"10.00 USD","dimensions":{dimensions}}},{{"side":"credit","account":"1000","amount":"10.00 USD"}}]}}"#
            ),
        );
        run(
            &f.book,
            &[
                "post",
                "--intent",
                &intent,
                "--evidence",
                text(&evidence, "oid"),
            ],
        )
    };
    let before = f.head();
    let recorded = ok(
        &f.book,
        &[
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "SALES",
            "--allow",
            "ENG",
            "--forbid",
            "SHARED",
            "--key",
            "restricted-rent",
        ],
    );
    let first_policy = integer(&recorded, "recorded_at");
    assert_eq!(get(&recorded, "allowed").render(), r#"["ENG","SALES"]"#);
    assert_eq!(get(&recorded, "forbidden").render(), r#"["SHARED"]"#);
    assert!(first_policy > before);
    let old = ok(
        &f.book,
        &[
            "dimension",
            "constraints",
            "--as-known-at",
            &before.to_string(),
        ],
    );
    assert!(get(&old, "constraints").as_arr().unwrap().is_empty());
    let unchanged = f.head();
    let retry = ok(
        &f.book,
        &[
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "ENG",
            "--allow",
            "SALES",
            "--forbid",
            "SHARED",
            "--key",
            "restricted-rent",
        ],
    );
    assert_eq!(get(&retry, "already_recorded"), &Json::Bool(true));
    assert_eq!(
        get(&retry, "control_entry"),
        get(&recorded, "control_entry")
    );
    assert_eq!(f.head(), unchanged);
    let (code, conflict) = run(
        &f.book,
        &[
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "ENG",
            "--key",
            "restricted-rent",
        ],
    );
    assert_eq!(code, 6, "{}", conflict.render());
    assert!(
        conflict.render().contains("FA-REF-032"),
        "{}",
        conflict.render()
    );
    assert_eq!(f.head(), unchanged);
    let (code, forbidden) = post("shared-refused", r#"{"cost_center":"SHARED"}"#);
    assert_eq!(code, 3, "{}", forbidden.render());
    assert!(
        forbidden.render().contains("FA-REF-207"),
        "{}",
        forbidden.render()
    );
    assert_eq!(f.head(), unchanged);
    let (code, allowed) = post("eng-permitted", r#"{"cost_center":"ENG"}"#);
    assert_eq!(code, 0, "{}", allowed.render());
    let original = text(&allowed, "vid").to_string();

    ok(
        &f.book,
        &[
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow-none",
        ],
    );
    ok(
        &f.book,
        &["dimension", "require", "cost_center", "6100", "--remove"],
    );
    let unchanged = f.head();
    let (code, forbidden) = post("eng-refused", r#"{"cost_center":"ENG"}"#);
    assert_eq!(code, 3, "{}", forbidden.render());
    assert!(
        forbidden.render().contains("FA-REF-207"),
        "{}",
        forbidden.render()
    );
    assert_eq!(f.head(), unchanged);
    let (code, optional) = post("untagged-permitted", "{}");
    assert_eq!(code, 0, "{}", optional.render());
    // The same tightened policy must not strand the earlier lawful entry.
    ok(&f.book, &["reverse", &original, "--reason", "WrongAccount"]);

    ok(&f.book, &["dimension", "require", "cost_center", "6100"]);
    let unchanged = f.head();
    let (code, missing) = post("untagged-refused", "{}");
    assert_eq!(code, 3, "{}", missing.render());
    assert!(
        missing.render().contains("FA-REF-005"),
        "{}",
        missing.render()
    );
    assert_eq!(f.head(), unchanged);
    let clear = ok(
        &f.book,
        &["dimension", "constrain", "cost_center", "6100", "--clear"],
    );
    assert_eq!(get(&clear, "allowed"), &Json::Null);
    assert!(get(&clear, "forbidden").as_arr().unwrap().is_empty());
    let (code, now_allowed) = post("shared-now-permitted", r#"{"cost_center":"SHARED"}"#);
    assert_eq!(code, 0, "{}", now_allowed.render());
    let unchanged = f.head();
    let (code, still_required) = post("untagged-still-refused", "{}");
    assert_eq!(code, 3, "{}", still_required.render());
    assert!(still_required.render().contains("FA-REF-005"));
    assert_eq!(f.head(), unchanged);

    let historical = ok(
        &f.book,
        &[
            "dimension",
            "constraints",
            "cost_center",
            "--as-known-at",
            &first_policy.to_string(),
        ],
    );
    let rows = get(&historical, "constraints").as_arr().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(text(&rows[0], "account"), "6100");
    assert_eq!(get(&rows[0], "allowed").render(), r#"["ENG","SALES"]"#);
    assert_eq!(
        get(&rows[0], "control_entry"),
        get(&recorded, "control_entry")
    );
    let current = ok(&f.book, &["dimension", "constraints", "cost_center"]);
    let rows = get(&current, "constraints").as_arr().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(get(&rows[0], "allowed"), &Json::Null);
    assert_eq!(get(&rows[0], "control_entry"), get(&clear, "control_entry"));
    // The new schema controls must not break chart replay or report folds.
    ok(&f.book, &["chart", "list"]);
    f.assert_cell("SHARED", "110.00 USD", "0.00 USD");
    f.assert_cell("ENG", "10.00 USD", "10.00 USD");
}

#[test]
fn dimension_constraint_cli_rejects_ambiguous_or_unknown_policies_without_writes() {
    let f = Fixture::new();
    let before = f.head();
    for args in [
        vec!["dimension", "constrain", "cost_center", "6100"],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "ENG",
            "--allow",
            "ENG",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "ENG",
            "--forbid",
            "ENG",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow-none",
            "--allow",
            "ENG",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--clear",
            "--forbid",
            "ENG",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "NO-SUCH-CENTER",
        ],
        vec![
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--allow",
            "ENG",
            "--remove",
        ],
        vec!["dimension", "list", "cost_center", "--allow", "ENG"],
        vec!["dimension", "constraints", "cost_center", "--clear"],
    ] {
        let (code, refusal) = run(&f.book, &args);
        assert_ne!(code, 0, "args={args:?}: {}", refusal.render());
        assert_eq!(f.head(), before, "args={args:?}");
    }
    let denied = ok(
        &f.book,
        &[
            "dimension",
            "constrain",
            "cost_center",
            "6100",
            "--forbid",
            "SALES",
        ],
    );
    assert_eq!(get(&denied, "allowed"), &Json::Null);
    assert_eq!(get(&denied, "forbidden").render(), r#"["SALES"]"#);
}

/// The legs of an entry as `side amount dimension=value …`.
fn shown_legs(book: &Path, vid: &str) -> Vec<String> {
    let entry = ok(book, &["entry", "show", vid]);
    let legs = get(&entry, "legs").as_arr().unwrap();
    legs.iter()
        .map(|leg| {
            let mut line = format!("{} {}", text(leg, "side"), text(leg, "amount"));
            for tag in get(leg, "dimensions").as_arr().unwrap() {
                line += &format!(" {}={}", text(tag, "dimension"), text(tag, "value"));
            }
            line
        })
        .collect()
}

/// In a book of several companies an allocation belongs to one of them. Its
/// intent names it once, in `entity`, for the source and for every target.
#[test]
fn an_allocation_in_a_book_of_several_companies_names_its_company() {
    let f = Fixture {
        dir: new_dir(),
        book: PathBuf::new(),
        dimensions: BTreeMap::new(),
    };
    let f = Fixture {
        book: f.dir.join("book"),
        ..f
    };
    ok(
        &f.book,
        &[
            "book",
            "create",
            "--name",
            "Group",
            "--entity",
            "MAIN:Main Co",
            "--entity",
            "WEST:West Co",
        ],
    );
    let chart = write(
        &f.dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"6100","name":"Office rent","type":"Expense","unit":"USD"},{"code":"6200","name":"Shop rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&f.book, &["chart", "import", &chart]);
    ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&f.book, &["period", "open", "FY2026-P03"]);
    let added = ok(
        &f.book,
        &["dimension", "add", "cost_center", "ENG", "--name", "Eng"],
    );
    let eng = format!("cost_center={}", text(get(&added, "value"), "vid"));
    let bill = write(&f.dir, "rent.txt", "March rent: 40.00 and 50.00 USD");
    let bill = ok(
        &f.book,
        &[
            "document",
            "add",
            &bill,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let [main, west] = [("MAIN", "40.00 USD"), ("WEST", "50.00 USD")].map(|(company, amount)| {
        let intent = write(
            &f.dir,
            &format!("{company}.json"),
            format!(
                r#"{{"effective_date":"2026-03-05","idempotency_key":"rent-{company}","legs":[{{"side":"debit","account":"6000","amount":"{amount}","entity":"{company}"}},{{"side":"credit","account":"1000","amount":"{amount}","entity":"{company}"}}]}}"#
            ),
        );
        let posted = ok(
            &f.book,
            &["post", "--intent", &intent, "--evidence", text(&bill, "oid")],
        );
        let leg = shown_legs(&f.book, text(&posted, "vid")).swap_remove(0);
        leg.strip_prefix(&format!("debit {amount} "))
            .unwrap_or_else(|| panic!("{leg}"))
            .to_string()
    });
    assert_ne!(main, west);

    let intent = |key: &str, named: &str, rest: &str| {
        write(
            &f.dir,
            &format!("{key}.json"),
            format!(
                r#"{{"source":"6000",{named}"effective_date":"2026-03-10","idempotency_key":"{key}","description":"Rent by use","method":"largest_remainder",{rest}}}"#
            ),
        )
    };
    let whole = r#""source_period":"FY2026-P03","targets":[{"account":"6100","weight":1},{"account":"6200","weight":1}]"#;
    let before = f.head();
    let explicit = r#""source_side":"credit","total":"40.00 USD","targets":[{"account":"6100","weight":1,"dimensions":{"cost_center":"ENG"}},{"account":"6200","weight":3}]"#;
    // The balance is not zero: it belongs to two companies, and none is named.
    for (key, amount) in [("unnamed", whole), ("unnamed-total", explicit)] {
        let unnamed = intent(key, "", amount);
        let (exit, refused) = run(&f.book, &["allocate", "--intent", &unnamed]);
        assert_eq!(
            (exit, text(&refused, "refusal_id")),
            (3, "FA-REF-005"),
            "{}",
            refused.render()
        );
        let fix = text(&refused, "fix");
        assert!(
            fix.contains("`entity`") && fix.contains("MAIN, WEST"),
            "{fix}"
        );
    }
    let unknown = intent("unknown", r#""entity":"NORTH","#, explicit);
    let (exit, refused) = run(&f.book, &["allocate", "--intent", &unknown]);
    assert_eq!(
        (exit, text(&refused, "refusal_id")),
        (3, "FA-REF-104"),
        "{}",
        refused.render()
    );
    let value = main.strip_prefix("legal_entity=").unwrap();
    let twice = format!(r#""entity":"MAIN","dimensions":[{{"dimension":1,"value":"{value}"}}],"#);
    for (key, named, why) in [
        ("twice", twice.as_str(), "names a dimension twice"),
        (
            "blank",
            r#""entity":"","#,
            "entity must be a non-empty code",
        ),
    ] {
        let refused_intent = intent(key, named, explicit);
        let (exit, refused) = run(&f.book, &["allocate", "--intent", &refused_intent]);
        assert_eq!(exit, 2, "{}", refused.render());
        assert!(
            text(&refused, "message").contains(why),
            "{}",
            refused.render()
        );
    }
    assert_eq!(f.head(), before);

    // One company's balance is what is allocated, not the book's.
    let shared = intent("west", r#""entity":"WEST","#, whole);
    let posted = ok(&f.book, &["allocate", "--intent", &shared]);
    assert_eq!(
        shown_legs(&f.book, text(&posted, "vid")),
        [
            format!("credit 50.00 USD {west}"),
            format!("debit 25.00 USD {west}"),
            format!("debit 25.00 USD {west}"),
        ]
    );
    let shared = intent("main", r#""entity":"MAIN","#, explicit);
    let posted = ok(&f.book, &["allocate", "--intent", &shared]);
    assert_eq!(
        shown_legs(&f.book, text(&posted, "vid")),
        [
            format!("credit 40.00 USD {main}"),
            format!("debit 10.00 USD {main} {eng}"),
            format!("debit 30.00 USD {main}"),
        ]
    );
}
