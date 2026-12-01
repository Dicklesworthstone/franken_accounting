//! Native member books through the real persisted CLI and its authority boundary.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Books, Files, Stdin, run_for_daemon, run_with_authority};
use fa_cli::json::{self, Json};
use fa_cli::lease::Lease;
use fa_cli::verbs::registry;

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-multi-book-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("fixture directory: {error}"),
        }
    }
}

fn data(output: &str) -> Json {
    json::parse(output.lines().last().expect("robot event"))
        .unwrap()
        .get("data")
        .unwrap()
        .clone()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).unwrap()
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).unwrap()
}

fn set(value: &mut Json, key: &str, replacement: Json) {
    let Json::Obj(fields) = value else {
        panic!("object")
    };
    if let Some((_, field)) = fields.iter_mut().find(|(field, _)| field == key) {
        *field = replacement;
    } else {
        fields.push((key.to_string(), replacement));
    }
}

fn member(value: &mut Json, index: usize) -> &mut Json {
    let Json::Obj(fields) = value else {
        panic!("input object")
    };
    let Json::Arr(members) = &mut fields
        .iter_mut()
        .find(|(key, _)| key == "members")
        .unwrap()
        .1
    else {
        panic!("members array");
    };
    &mut members[index]
}

struct Fixture {
    dir: PathBuf,
    group: PathBuf,
    parent: PathBuf,
    subsidiary: PathBuf,
    parent_evidence: String,
    subsidiary_evidence: String,
    group_at: u64,
    parent_at: u64,
    subsidiary_at: u64,
}

impl Fixture {
    fn new() -> Self {
        let dir = temporary();
        let mut f = Self {
            group: dir.join("group"),
            parent: dir.join("parent"),
            subsidiary: dir.join("subsidiary"),
            dir,
            parent_evidence: String::new(),
            subsidiary_evidence: String::new(),
            group_at: 0,
            parent_at: 0,
            subsidiary_at: 0,
        };
        f.ok(
            &f.group,
            &[
                "book",
                "create",
                "--name",
                "Group",
                "--entity",
                "P:Parent",
                "--entity",
                "S:Subsidiary",
            ],
        );
        f.ok(
            &f.parent,
            &[
                "book",
                "create",
                "--name",
                "Parent source",
                "--entity",
                "LOCAL-P:Local parent",
            ],
        );
        f.ok(
            &f.subsidiary,
            &[
                "book",
                "create",
                "--name",
                "Subsidiary source",
                "--entity",
                "LOCAL-S:Local subsidiary",
            ],
        );
        let charts = [
            (
                &f.group,
                "group-chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
            ),
            (
                &f.parent,
                "parent-chart.json",
                r#"{"accounts":[{"code":"P100","name":"Parent cash","type":"Asset","unit":"USD"},{"code":"P150","name":"Parent investment","type":"Asset","unit":"USD"},{"code":"P300","name":"Parent capital","type":"Equity","unit":"USD"}]}"#,
            ),
            (
                &f.subsidiary,
                "subsidiary-chart.json",
                r#"{"accounts":[{"code":"S100","name":"Subsidiary cash","type":"Asset","unit":"USD"},{"code":"S300","name":"Subsidiary capital","type":"Equity","unit":"USD"},{"code":"S400","name":"Subsidiary revenue","type":"Revenue","unit":"USD"},{"code":"S500","name":"Subsidiary expense","type":"Expense","unit":"USD"}]}"#,
            ),
        ];
        for (book, name, chart) in charts {
            let path = f.file(name, chart);
            f.ok(book, &["chart", "import", &path]);
            f.ok(book, &["period", "create", "--fiscal-year", "2026"]);
            f.ok(book, &["period", "open", "FY2026-P03"]);
        }
        f.parent_evidence = f.evidence(&f.parent, "parent-evidence.txt");
        f.subsidiary_evidence = f.evidence(&f.subsidiary, "subsidiary-evidence.txt");
        f.post(
            &f.parent,
            "LOCAL-P",
            &f.parent_evidence,
            "parent-capital",
            &[("debit", "P100", "1000.00"), ("credit", "P300", "1000.00")],
        );
        f.post(
            &f.parent,
            "LOCAL-P",
            &f.parent_evidence,
            "parent-investment",
            &[("debit", "P150", "400.00"), ("credit", "P100", "400.00")],
        );
        f.post(
            &f.subsidiary,
            "LOCAL-S",
            &f.subsidiary_evidence,
            "subsidiary-capital",
            &[("debit", "S100", "500.00"), ("credit", "S300", "500.00")],
        );
        f.post(
            &f.subsidiary,
            "LOCAL-S",
            &f.subsidiary_evidence,
            "subsidiary-trade",
            &[
                ("debit", "S100", "60.00"),
                ("debit", "S500", "40.00"),
                ("credit", "S400", "100.00"),
            ],
        );
        f.ok(
            &f.group,
            &[
                "party",
                "relate",
                "P",
                "S",
                "--kind",
                "owns",
                "--basis",
                "equity_voting",
                "--valid-from",
                "2026-01-01",
                "--pct",
                "8000/10000",
            ],
        );
        f.group_at = f.head(&f.group);
        f.parent_at = f.head(&f.parent);
        f.subsidiary_at = f.head(&f.subsidiary);
        f
    }

    fn file(&self, name: &str, contents: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn run(&self, book: &Path, args: &[&str]) -> (i32, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&self.dir)
            .arg("--book")
            .arg(book)
            .args(args)
            .args(["--json", "--via", "direct"])
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env_remove("FA_KEYS")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        for line in stdout.lines() {
            registry()
                .unwrap()
                .check_line(line)
                .unwrap_or_else(|error| {
                    panic!("{args:?}: {error}\n{stdout}");
                });
        }
        (output.status.code().unwrap_or(-1), stdout)
    }

    fn ok(&self, book: &Path, args: &[&str]) -> Json {
        let (exit, output) = self.run(book, args);
        assert_eq!(exit, 0, "{args:?}: {output}");
        data(&output)
    }

    fn head(&self, book: &Path) -> u64 {
        let (exit, output) = self.run(book, &["book", "info"]);
        assert_eq!(exit, 0, "{output}");
        let event = json::parse(output.lines().last().unwrap()).unwrap();
        let Some(Json::Int(at)) = event.get("coordinate").unwrap().get("known_at") else {
            panic!("book coordinate");
        };
        u64::try_from(*at).unwrap()
    }

    fn evidence(&self, book: &Path, name: &str) -> String {
        let path = self.file(name, "Native member source accounting evidence.");
        text(
            &self.ok(
                book,
                &[
                    "document",
                    "add",
                    &path,
                    "--kind",
                    "Invoice",
                    "--grade",
                    "HumanUpload",
                ],
            ),
            "oid",
        )
        .to_string()
    }

    fn post(
        &self,
        book: &Path,
        entity: &str,
        evidence: &str,
        key: &str,
        legs: &[(&str, &str, &str)],
    ) {
        let legs = legs.iter().map(|(side, account, amount)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#)
        }).collect::<Vec<_>>().join(",");
        let input = self.file(&format!("{key}.json"), &format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{legs}]}}"#,
        ));
        self.ok(book, &["post", "--intent", &input]);
    }

    fn manifest(&self) -> Json {
        json::parse(&format!(
            r#"{{"members":[{{"entity":"P","book":"parent","period":"FY2026-P03","known_at":{},"mapping_version":1,"accounts":{{"P100":"1000","P150":"1500","P300":"3000"}}}},{{"entity":"S","book":"subsidiary","period":"FY2026-P03","known_at":{},"mapping_version":7,"accounts":{{"S100":"1000","S300":"3000","S400":"4000","S500":"5000"}}}}]}}"#,
            self.parent_at, self.subsidiary_at,
        )).unwrap()
    }

    fn consolidate(&self, name: &str, manifest: &Json) -> (i32, String) {
        let path = self.file(name, &manifest.render());
        self.run(
            &self.group,
            &[
                "consolidate",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                &self.group_at.to_string(),
                "--input",
                &path,
            ],
        )
    }
}

fn assert_group(report: &Json, assets: &str, nci: &str, income: &str) {
    assert_eq!(report.get("multi_book"), Some(&Json::Bool(true)));
    assert_eq!(report.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(report, "base_unit"), "USD");
    assert_eq!(rows(report, "members").len(), 2);
    assert_eq!(rows(report, "member_sources").len(), 2);
    assert_eq!(text(report, "input_digest").len(), 64);
    assert_eq!(text(report, "run_digest").len(), 64);
    assert_eq!(
        text(
            &rows(report, "equity")[0],
            "non_controlling_interest_equity"
        ),
        nci
    );
    for (statement, code, amount) in [
        ("balance_sheet", "assets", assets),
        ("balance_sheet", "total_equity", assets),
        ("balance_sheet", "balance_check", "0.00 USD"),
        ("income_statement", "net_income", income),
    ] {
        let statement = report.get(statement).unwrap();
        assert_eq!(
            text(statement, "scope"),
            "multi-book-functional-consolidated"
        );
        let line = rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code)
            .unwrap();
        assert_eq!(rows(line, "amounts"), [Json::Str(amount.to_string())]);
    }
}

#[test]
fn native_multi_book_cli_maps_accounts_and_replays_independent_member_prefixes() {
    let f = Fixture::new();
    let original = f.manifest();
    let (exit, output) = f.consolidate("members.json", &original);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group(&report, "1160.00 USD", "112.00 USD", "48.00 USD");
    for (entity, expected) in [("P", f.parent_at), ("S", f.subsidiary_at)] {
        let source = rows(&report, "member_sources")
            .iter()
            .find(|source| text(source, "entity") == entity)
            .unwrap();
        assert_eq!(
            source.get("known_at"),
            Some(&Json::Int(i128::from(expected)))
        );
        assert_eq!(text(source, "source_digest").len(), 64);
        assert!(!rows(source, "account_mapping").is_empty());
    }
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    f.post(
        &f.subsidiary,
        "LOCAL-S",
        &f.subsidiary_evidence,
        "later-sale",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    let later = f.head(&f.subsidiary);
    let (exit, output) = f.consolidate("historical.json", &original);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(
        data(&output),
        report,
        "a later source publication cannot move a pinned member"
    );

    let mut updated = original.clone();
    set(
        member(&mut updated, 1),
        "known_at",
        Json::Int(i128::from(later)),
    );
    let (exit, output) = f.consolidate("updated.json", &updated);
    assert_eq!(exit, 0, "{output}");
    let revised = data(&output);
    assert_group(&revised, "1185.00 USD", "117.00 USD", "68.00 USD");
    assert_ne!(revised.get("run_digest"), report.get("run_digest"));
    assert_ne!(revised.get("input_digest"), report.get("input_digest"));
    assert_eq!(
        f.head(&f.group),
        f.group_at,
        "consolidation posts no entries"
    );
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), later);
}

#[test]
fn native_multi_book_cli_refuses_bad_input_before_loading_and_rejects_incompatible_sources() {
    let f = Fixture::new();
    let lease_name = registry().unwrap().daemon.lease.clone();
    let parent_note = std::fs::read(f.parent.join(&lease_name)).unwrap();
    let sub_note = std::fs::read(f.subsidiary.join(&lease_name)).unwrap();
    for (field, value) in [
        ("known_at", Json::Str("HEAD".into())),
        ("known_at", Json::Int(0)),
        ("known_at", Json::Int(i128::from(u64::MAX) + 1)),
        ("mapping_version", Json::Int(0)),
        ("accounts", Json::Arr(Vec::new())),
        ("unexpected", Json::Bool(true)),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("malformed.json", &input);
        assert_eq!(exit, 2, "{field}: {output}");
        assert_eq!(
            std::fs::read(f.parent.join(&lease_name)).unwrap(),
            parent_note
        );
        assert_eq!(
            std::fs::read(f.subsidiary.join(&lease_name)).unwrap(),
            sub_note
        );
    }
    for (field, value, expected) in [
        ("book", Json::Str("parent/.".into()), "distinct"),
        ("book", Json::Str("group".into()), "distinct"),
        ("entity", Json::Str("P".into()), "duplicate"),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("duplicate.json", &input);
        assert_eq!(exit, 2, "{output}");
        assert!(output.contains(expected), "{output}");
    }
    for (field, value) in [
        ("period", Json::Str("FY2026-P02".into())),
        (
            "accounts",
            json::parse(r#"{"S100":"1000","S300":"3000","S400":"4000"}"#).unwrap(),
        ),
        (
            "accounts",
            json::parse(r#"{"S100":"1000","S300":"3000","S400":"1000","S500":"5000"}"#).unwrap(),
        ),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("incompatible.json", &input);
        assert_eq!(exit, 3, "{field}: {output}");
    }
    let held = Lease::acquire(&f.subsidiary, &lease_name, "test writer").unwrap();
    let (exit, output) = f.consolidate("held-member.json", &f.manifest());
    assert_eq!(exit, 6, "{output}");
    assert!(output.contains("FA-REF-018"), "{output}");
    drop(held);
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
}

#[test]
fn native_multi_book_cli_denies_bound_and_daemon_host_paths_before_input() {
    let missing = temporary().join("unopened-group");
    let authority = LaunchAuthority::new(
        missing.clone(),
        None,
        "reader",
        LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let argv: Vec<String> = [
        "consolidate",
        "--period",
        "FY2026-P03",
        "--input",
        "-",
        "--json",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let (exit, output) = run_with_authority(
        &argv,
        Books::Dir,
        Files {
            cwd: None,
            stdin: Stdin::Missing,
        },
        &authority,
        true,
    );
    assert_eq!(exit, 7, "{output:?}");
    let event = json::parse(output.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(event.get("book"), Some(&Json::Null));
    assert_eq!(event.get("coordinate"), Some(&Json::Null));
    assert!(!missing.exists());

    let f = Fixture::new();
    let keys = fa::BookKeys::load(&f.group.join("book.keys")).unwrap();
    let mut book = fa::Book::open_dir(&f.group, keys, fa::Entropy::production()).unwrap();
    let (exit, output) = run_for_daemon(
        &argv,
        &mut book,
        f.group.clone(),
        Some(f.dir.clone()),
        Some(f.dir.clone()),
        Stdin::Missing,
        true,
    );
    assert_eq!(exit, 7, "{output:?}");
    assert!(
        output.stdout.contains("native multi-book consolidation"),
        "{output:?}"
    );
    drop(book);
    assert_eq!(f.head(&f.group), f.group_at);
}
