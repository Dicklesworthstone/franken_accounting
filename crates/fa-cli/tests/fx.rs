//! Retained rational Rate documents reach the live valuation and functional
//! fold through real CLI processes. Reopened native entries remain the oracle.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa::{Book, BookKeys, Entropy};
use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json, s};
use fa_model::Entry;
use fgdb_types::VId;

#[path = "cli_support/older_book.rs"]
mod older_book;

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match value.get(key).expect(key) {
        Json::Int(value) => *value,
        other => panic!("{key} is not an integer: {other:?}"),
    }
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn run(book: &Path, args: &[&str], stdin: Option<&str>) -> (i32, Json) {
    let (status, mut output) = run_many(book, args, stdin);
    assert_eq!(output.len(), 1, "{args:?}: {output:?}");
    (status, output.remove(0))
}

fn run_many(book: &Path, args: &[&str], stdin: Option<&str>) -> (i32, Vec<Json>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run fa");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let registry = fa_cli::verbs::registry().unwrap();
    let lines = stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error}\n{stdout}\n{stderr}"));
            json::parse(line).unwrap()
        })
        .collect();
    (output.status.code().unwrap(), lines)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run(book, args, None);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn head(book: &Path) -> i128 {
    let output = ok(book, &["book", "info"]);
    integer(output.get("coordinate").unwrap(), "known_at")
}

/// AccessEvents recorded after `since` (fa-7dw): a read-only token's command
/// records one before it observes the book, refused or not.
fn access_events_since(book: &Path, since: i128) -> i128 {
    let log = ok(book, &["access", "log", "--since", &since.to_string()]);
    integer(log.get("data").unwrap(), "count")
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        Self::build(None)
    }

    /// `development_keys`: create the book in process with
    /// `BookKeys::for_development(seed)`, so a test can reopen its store
    /// directly (a planted defect); otherwise `fa book create` makes it.
    fn build(development_keys: Option<u8>) -> Self {
        Self::build_with_group(development_keys, false)
    }

    fn build_with_group(development_keys: Option<u8>, group: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-fx-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create retained fixture {}: {error}", dir.display()),
            }
        };
        let book = dir.join("book");
        match development_keys {
            None => {
                assert!(
                    !group,
                    "the group fixture uses known keys for corruption tests"
                );
                ok(&book, &["book", "create", "--name", "Exact FX"]);
            }
            Some(seed) => {
                let units = fa_money::UnitRegistry::embedded().unwrap();
                let keys = BookKeys::for_development(seed);
                let created = Book::create_dir(
                    &book,
                    keys.clone(),
                    fa_journal::BookSpec {
                        book_id: fa_model::Id128([seed; 16]),
                        name: "Exact FX".into(),
                        base_unit: units.lookup("USD").unwrap(),
                        calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
                        time_zone_policy: None,
                        entities: if group {
                            [("P", "Parent"), ("S1", "Sub One"), ("S2", "Sub Two")]
                                .into_iter()
                                .map(|(code, name)| fa_journal::genesis::LegalEntitySpec {
                                    code: code.into(),
                                    name: name.into(),
                                    functional_unit: units.lookup("USD").unwrap(),
                                })
                                .collect()
                        } else {
                            Vec::new()
                        },
                        opening_date: None,
                    },
                    Entropy::deterministic(u64::from(seed)),
                )
                .unwrap();
                keys.save(&book.join("book.keys")).unwrap();
                drop(created);
            }
        }
        let chart = dir.join("chart.json");
        let accounts = if group {
            r#"{"accounts":[
{"code":"1000","name":"EUR Cash","type":"Asset","unit":"EUR"},
{"code":"1100","name":"USD Cash","type":"Asset","unit":"USD"},
{"code":"1300","name":"EUR Due from affiliates","type":"Asset","unit":"EUR","roles":["intercompany"]},
{"code":"1500","name":"USD Investments","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2300","name":"EUR Due to affiliates","type":"Liability","unit":"EUR","roles":["intercompany"]},
{"code":"3000","name":"USD Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3010","name":"EUR Capital","type":"Equity","unit":"EUR","roles":["contributed_capital"]},
{"code":"3200","name":"NCI equity","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
{"code":"4300","name":"EUR Intercompany fees","type":"Revenue","unit":"EUR","roles":["intercompany_activity"]},
{"code":"5000","name":"USD Expense","type":"Expense","unit":"USD"},
{"code":"5100","name":"EUR Expense","type":"Expense","unit":"EUR"},
{"code":"5300","name":"EUR Intercompany expense","type":"Expense","unit":"EUR","roles":["intercompany_activity"]},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#
        } else {
            r#"{"accounts":[{"code":"1000","name":"EUR Cash","type":"Asset","unit":"EUR"},{"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},{"code":"1100","name":"USD Cash","type":"Asset","unit":"USD"},{"code":"4100","name":"USD Revenue","type":"Revenue","unit":"USD"}]}"#
        };
        std::fs::write(&chart, accounts).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P03"]);
        let source = dir.join("receipt.txt");
        std::fs::write(&source, "Invoice supporting the exact FX fixture.").unwrap();
        let added = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        );
        Self {
            dir,
            book,
            evidence: text(data(&added), "oid").into(),
        }
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    fn rate_source(
        &self,
        name: &str,
        purpose: &str,
        date: &str,
        num: &str,
        den: &str,
        rounding: &str,
    ) -> String {
        format!(
            r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"{den}","rounding":"{rounding}","as_of":"{date}","retrieved_at_ns":1772712000000000000,"purpose":"{purpose}","source":"uploaded fixture {name}"}}"#
        )
    }

    fn rate(
        &self,
        name: &str,
        purpose: &str,
        date: &str,
        num: &str,
        den: &str,
        rounding: &str,
    ) -> Json {
        let path = self.file(
            &format!("{name}.json"),
            &self.rate_source(name, purpose, date, num, den, rounding),
        );
        ok(&self.book, &["fx", "rate", "add", "--from-json", &path])
    }

    fn intent(&self, key: &str, rate_oid: &str, law: &str) -> String {
        self.file(&format!("{key}.json"), &format!(r#"{{"effective_date":"2026-03-05","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"{law}","rates":["D:{rate_oid}"]}}}}"#))
    }

    fn post(&self, path: &str) -> Json {
        ok(
            &self.book,
            &["post", "--intent", path, "--evidence", &self.evidence],
        )
    }

    fn entry(&self, vid: &str) -> Entry {
        let keys = BookKeys::load(&self.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&self.book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
        book.read_entry(&read_cap, VId(u128::from_str_radix(vid, 16).unwrap()))
            .unwrap()
            .unwrap()
            .unwrap()
            .0
    }

    fn activity(&self) -> Json {
        ok(
            &self.book,
            &["tb", "--functional", "--activity", "--period", "FY2026-P03"],
        )
    }
}

#[test]
fn retained_spot_rate_values_native_entry_and_functional_activity_after_reopen() {
    let f = Fixture::new();
    let added = f.rate("spot", "spot_close", "2026-03-05", "110", "100", "HalfEven");
    assert_eq!(text(&added, "event"), "fx_rate_added");
    assert_eq!(text(data(&added), "rate_num"), "11");
    assert_eq!(text(data(&added), "rate_den"), "10");
    assert_eq!(text(data(&added), "grade"), "HumanUpload");
    let oid = text(data(&added), "oid");
    let before_retry = head(&f.book);
    let retry = f.rate("spot", "spot_close", "2026-03-05", "11", "10", "HalfEven");
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(data(&retry).get("oid"), data(&added).get("oid"));
    assert_eq!(head(&f.book), before_retry);

    let posted = f.post(&f.intent("sale", oid, "SpotClose"));
    let entry = f.entry(text(data(&posted), "vid"));
    let native = &entry.proposal;
    assert_eq!(native.legs.len(), 2);
    assert!(native.legs.iter().all(|leg| leg.amount.mantissa == 10_000));
    assert!(
        native
            .legs
            .iter()
            .all(|leg| leg.base_amount.unwrap().mantissa == 11_000)
    );
    let base = native.base_totals.as_ref().unwrap();
    assert_eq!((base.debits, base.credits), (11_000, 11_000));
    assert_eq!(base.fx_law_oid, fa::FxLawId::SpotClose.oid());
    assert_eq!(base.rate_doc_oids.len(), 1);
    assert!(
        native
            .evidence
            .iter()
            .any(|evidence| evidence.role == 3 && evidence.document_oid == base.rate_doc_oids[0])
    );

    let tb = ok(&f.book, &["tb", "--activity", "--period", "FY2026-P03"]);
    let euro = rows(data(&tb), "unit_totals")
        .iter()
        .find(|row| text(row, "unit") == "EUR")
        .unwrap();
    assert_eq!(text(euro, "debits"), "100.00 EUR");
    assert_eq!(text(euro, "credits"), "100.00 EUR");
    let activity = f.activity();
    assert_eq!(text(&activity, "event"), "functional_trial_balance");
    assert!(activity.get("book").is_some_and(|book| book != &Json::Null));
    assert!(
        activity
            .get("coordinate")
            .is_some_and(|coordinate| coordinate != &Json::Null)
    );
    assert_eq!(text(data(&activity), "scope"), "period_activity");
    assert_eq!(text(data(&activity), "base_unit"), "USD");
    assert_eq!(
        text(data(&activity).get("totals").unwrap(), "debits"),
        "110.00 USD"
    );
    assert_eq!(data(&activity).get("balanced"), Some(&Json::Bool(true)));
    assert_eq!(rows(data(&activity), "pending_rows").len(), 0);
    let cash = rows(data(&activity), "rows")
        .iter()
        .find(|row| text(row, "account") == "1000")
        .unwrap();
    assert_eq!(text(cash, "net"), "110.00 USD");

    // A later retained quote is not a new valuation of an old journal entry.
    f.rate("later", "spot_close", "2026-03-05", "9", "1", "HalfEven");
    let unchanged = f.activity();
    for field in ["rows", "totals", "entries", "fold_digest"] {
        assert_eq!(data(&unchanged).get(field), data(&activity).get(field));
    }
}

#[test]
fn functional_branch_reads_preserve_reviewed_fx_and_their_distinct_source_prefixes() {
    let f = Fixture::new();
    let rate = f.rate(
        "branch-spot",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    let rate_oid = text(data(&rate), "oid");
    let original = f.post(&f.intent("branch-original", rate_oid, "SpotClose"));
    let original_vid = text(data(&original), "vid");
    let original_entry = f.entry(original_vid);
    ok(&f.book, &["draft", "new", "fx-review", "--as", "preparer"]);
    let drafted = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("branch-draft", rate_oid, "SpotClose"),
            "--evidence",
            &f.evidence,
            "--draft",
            "fx-review",
            "--as",
            "preparer",
        ],
    );
    assert_eq!(text(&drafted, "event"), "draft_planned");
    let draft_entry = text(data(&drafted), "entry");
    ok(
        &f.book,
        &["scenario", "fork", "fx-case", "--date", "2026-03-05"],
    );
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            &f.intent("branch-scenario", rate_oid, "SpotClose"),
            "--evidence",
            &f.evidence,
            "--scenario",
            "fx-case",
        ],
    );

    // The draft rehearses against current trunk; the scenario retains its
    // fork. Neither may revalue its original EUR legs using this later quote.
    let later_rate = f.rate(
        "branch-later",
        "spot_close",
        "2026-03-05",
        "9",
        "1",
        "HalfEven",
    );
    f.post(&f.intent(
        "branch-later-sale",
        text(data(&later_rate), "oid"),
        "SpotClose",
    ));
    let before = head(&f.book);
    for (branch, expected) in [
        ("draft:fx-review", "1120.00 USD"),
        ("scenario:fx-case", "220.00 USD"),
    ] {
        for selection in [
            vec!["--period", "FY2026-P03"],
            vec!["--activity", "--period", "FY2026-P03"],
            vec!["--as-of", "2026-03-05"],
            vec!["--fiscal-year", "2026"],
        ] {
            let mut args = vec!["tb", "--functional", "--branch", branch];
            args.extend(selection);
            let report = ok(&f.book, &args);
            assert_eq!(text(report.get("coordinate").unwrap(), "branch"), branch);
            assert_eq!(report.get("certificate"), Some(&Json::Null));
            assert_eq!(text(data(&report), "base_unit"), "USD");
            assert_eq!(
                text(data(&report).get("totals").unwrap(), "debits"),
                expected
            );
            assert_eq!(
                text(data(&report).get("totals").unwrap(), "credits"),
                expected
            );
            assert_eq!(data(&report).get("balanced"), Some(&Json::Bool(true)));
            assert_eq!(functional_nets(&report).get("1000"), Some(&expected));
            assert_eq!(ok(&f.book, &args), report, "fixed review is deterministic");
            assert_eq!(head(&f.book), before, "review never publishes to trunk");
        }
        for (definition, line) in [
            ("balance-sheet", "assets"),
            ("income-statement", "net_income"),
        ] {
            let args = [
                "statement",
                definition,
                "--functional",
                "--for",
                "FY2026-P03",
                "--compare",
                "FY2026-P02",
                "--branch",
                branch,
            ];
            let report = ok(&f.book, &args);
            assert_eq!(text(report.get("coordinate").unwrap(), "branch"), branch);
            assert_eq!(report.get("certificate"), Some(&Json::Null));
            assert_eq!(data(&report).get("functional"), Some(&Json::Bool(true)));
            assert_eq!(text(data(&report), "base_unit"), "USD");
            assert_eq!(
                text(data(&report), "valuation_basis"),
                "retained-base-amounts"
            );
            let lines = rows(data(&report), "lines");
            assert!(lines.iter().all(|row| text(row, "unit") == "USD"));
            let selected = lines.iter().find(|row| text(row, "code") == line).unwrap();
            assert_eq!(
                rows(selected, "amounts"),
                &[s(expected), s("0.00 USD")],
                "{branch}: {definition} preserves original rates and comparative scope",
            );
            if definition == "balance-sheet" {
                let check = lines
                    .iter()
                    .find(|row| text(row, "code") == "balance_check")
                    .unwrap();
                assert_eq!(rows(check, "amounts"), &[s("0.00 USD"), s("0.00 USD")]);
            }
            assert_eq!(ok(&f.book, &args), report, "fixed review is deterministic");
            assert_eq!(head(&f.book), before, "statements never publish to trunk");
        }
    }
    let trunk = f.activity();
    assert_eq!(
        text(data(&trunk).get("totals").unwrap(), "debits"),
        "1010.00 USD"
    );
    let explicit_trunk = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--branch",
            "trunk",
        ],
    );
    assert_eq!(explicit_trunk, trunk);
    for definition in ["balance-sheet", "income-statement"] {
        let mut args = vec![
            "statement",
            definition,
            "--functional",
            "--for",
            "FY2026-P03",
        ];
        let implicit = ok(&f.book, &args);
        args.extend(["--branch", "trunk"]);
        assert_eq!(ok(&f.book, &args), implicit);
    }
    assert_eq!(f.entry(original_vid), original_entry);
    let absent = ok(&f.book, &["entry", "show", draft_entry]);
    assert_eq!(data(&absent).get("found"), Some(&Json::Bool(false)));
    assert_eq!(head(&f.book), before);

    // A scratch coordinate is neither a trunk sequence nor a portable report
    // certificate. Enabling the fold must retain every branch boundary.
    let output = f.dir.join("branch-must-not-certify.cert");
    for branch in ["draft:fx-review", "scenario:fx-case"] {
        for extra in [
            vec!["--certify"],
            vec!["--certificate-out", output.to_str().unwrap()],
            vec!["--as-known-at", "HEAD"],
            vec!["--known-at", "1"],
            vec!["--as-currently-stated"],
            vec!["--as-originally-reported"],
        ] {
            for mut args in [
                vec!["tb", "--functional", "--period", "FY2026-P03"],
                vec![
                    "statement",
                    "balance-sheet",
                    "--functional",
                    "--for",
                    "FY2026-P03",
                ],
                vec![
                    "statement",
                    "income-statement",
                    "--functional",
                    "--for",
                    "FY2026-P03",
                ],
            ] {
                args.extend(["--branch", branch]);
                args.extend(extra.iter().copied());
                let (status, denied) = run(&f.book, &args, None);
                assert_eq!(status, 2, "{args:?}: {}", denied.render());
                assert_eq!(text(&denied, "event"), "error");
                assert_eq!(head(&f.book), before);
                assert!(!output.exists());
            }
        }
    }
    // A branch selector does not grant read authority, including when it
    // names a nonexistent branch. Admission precedes any branch lookup.
    let poster = LaunchAuthority::new(
        f.book.clone(),
        None,
        "branch-post-only",
        LaunchProfile::Preparer,
        &["post"],
    )
    .unwrap();
    for branch in ["draft:fx-review", "scenario:fx-case", "scenario:absent"] {
        let (status, denied) = bound(
            &poster,
            &[
                "statement",
                "balance-sheet",
                "--functional",
                "--for",
                "FY2026-P03",
                "--branch",
                branch,
            ],
            None,
        );
        assert_eq!(status, 7, "{branch}: {}", denied.render());
        assert_eq!(denied.get("book"), Some(&Json::Null));
        assert_eq!(denied.get("coordinate"), Some(&Json::Null));
        assert_eq!(head(&f.book), before);
    }
}

fn settlement_fixture() -> (Fixture, String, String) {
    let f = Fixture::new();
    let chart = f.file(
        "settlement-chart.json",
        r#"{"accounts":[{"code":"3900","name":"FX conversion","type":"Equity","unit":"any-currency"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&f.book, &["chart", "import", &chart]);
    let party = f.file(
        "customer.json",
        r#"{"code":"CUST","kind":"Customer","name":"Foreign customer"}"#,
    );
    ok(&f.book, &["party", "add", &party]);
    let spot = f.rate(
        "invoice-spot",
        "spot_close",
        "2026-03-05",
        "21",
        "20",
        "HalfEven",
    );
    let invoice_path = f.file(
        "foreign-invoice.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"foreign-invoice","legs":[{{"side":"debit","account":"1200","party":"CUST","amount":"1000.00 EUR"}},{{"side":"credit","account":"4000","amount":"1000.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(data(&spot), "oid"),
        ),
    );
    let invoice = f.post(&invoice_path);
    let invoice_vid = text(data(&invoice), "vid").to_string();
    let rate = f.rate(
        "settlement",
        "settlement",
        "2026-03-06",
        "11",
        "10",
        "HalfEven",
    );
    let rate_oid = text(data(&rate), "oid").to_string();
    (f, invoice_vid, rate_oid)
}

#[test]
fn same_unit_foreign_and_native_group_use_retained_quotes_and_exact_cold_retry() {
    let f = Fixture::new();
    let chart = f.file(
        "native-receivable.json",
        r#"{"accounts":[{"code":"1300","name":"USD Receivable","type":"Asset","unit":"USD"}]}"#,
    );
    ok(&f.book, &["chart", "import", &chart]);
    let spot = f.rate(
        "same-unit-source",
        "spot_close",
        "2026-03-05",
        "3",
        "2",
        "HalfEven",
    );
    let settlement = f.rate(
        "same-unit-payment",
        "settlement",
        "2026-03-05",
        "3",
        "2",
        "HalfEven",
    );
    let changed = f.rate(
        "changed-payment",
        "settlement",
        "2026-03-05",
        "2",
        "1",
        "HalfEven",
    );
    let foreign = f.file("same-unit-invoice.json", &format!(r#"{{"effective_date":"2026-03-05","idempotency_key":"same-unit-invoice","legs":[{{"side":"debit","account":"1200","amount":"70.00 EUR"}},{{"side":"credit","account":"4000","amount":"70.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#, text(data(&spot), "oid")));
    let foreign = f.post(&foreign);
    let native = f.file("native-invoice.json", r#"{"effective_date":"2026-03-05","idempotency_key":"native-invoice","legs":[{"side":"debit","account":"1300","amount":"50.00 USD"},{"side":"credit","account":"4100","amount":"50.00 USD"}]}"#);
    let native = f.post(&native);
    let intent = |key: &str, rate: &str| {
        format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"{key}","evidence":["{}"],"legs":[{{"side":"debit","account":"1000","amount":"80.00 EUR"}},{{"side":"credit","account":"1200","amount":"80.00 EUR"}},{{"side":"debit","account":"1100","amount":"60.00 USD"}},{{"side":"credit","account":"1300","amount":"60.00 USD"}}],"payments":[{{"payment_leg":1,"targets":[{{"entry":"{}","ordinal":0}}]}},{{"payment_leg":3,"targets":[{{"entry":"{}","ordinal":0}}]}}],"fx":{{"law":"SettlementSpotCarrying","rates":["D:{rate}"]}}}}"#,
            f.evidence,
            text(data(&foreign), "vid"),
            text(data(&native), "vid")
        )
    };
    let bad = f.file(
        "same-unit-bad.json",
        &intent("changed-quote", text(data(&changed), "oid")),
    );
    let before = head(&f.book);
    let (status, refused) = run(&f.book, &["settle", "--intent", &bad], None);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-071");
    assert_eq!(head(&f.book), before);
    let path = f.file(
        "same-unit-group.json",
        &intent("same-unit-group", text(data(&settlement), "oid")),
    );
    let plan = f.dir.join("same-unit.plan").display().to_string();
    ok(
        &f.book,
        &[
            "settle",
            "--intent",
            &path,
            "--dry-run",
            "--plan-out",
            &plan,
        ],
    );
    assert_eq!(head(&f.book), before);
    let posted = ok(&f.book, &["commit", "--plan", &plan, "--grant", "read"]);
    let after = head(&f.book);
    assert_eq!(after, before + 1);
    let entry = f.entry(text(data(&posted), "vid"));
    assert_eq!(entry.proposal.legs.len(), 4);
    assert_eq!(entry.proposal.legs[1].amount.mantissa, 8_000);
    assert_eq!(entry.proposal.legs[1].settles[0].amount.mantissa, 7_000);
    assert_eq!(entry.proposal.legs[1].base_amount.unwrap().mantissa, 12_000);
    assert_eq!(entry.proposal.legs[3].settles[0].amount.mantissa, 5_000);
    let retry = ok(&f.book, &["commit", "--plan", &plan, "--grant", "read"]);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), after);
    // The command repeats like its plan (fa-nkew): it names the payment
    // instead of finding two receivables that are paid already.
    let again = ok(&f.book, &["settle", "--intent", &path]);
    assert_eq!(text(&again, "event"), "recorded");
    assert_eq!(text(data(&again), "vid"), text(data(&posted), "vid"));
    assert_eq!(head(&f.book), after);
    let verified = ok(&f.book, &["verify", "fx-conversion"]);
    assert_eq!(integer(data(&verified), "valued_entries"), 2);
    assert_eq!(
        integer(
            data(&verified).get("by_law").unwrap(),
            "SettlementSpotCarrying"
        ),
        1
    );
    ok(
        &f.book,
        &[
            "reverse",
            text(data(&posted), "vid"),
            "--reason",
            "WrongAccount",
        ],
    );
    ok(&f.book, &["verify", "fx-conversion"]);
    let items = ok(&f.book, &["open-items"]);
    for (source, open) in [(&foreign, "70.00 EUR"), (&native, "50.00 USD")] {
        let item = rows(data(&items), "items")
            .iter()
            .find(|item| {
                text(item, "entry") == text(data(source), "vid") && integer(item, "ordinal") == 0
            })
            .unwrap();
        assert_eq!(text(item, "open"), open);
    }
    // The dependency-free verifier gets only the produced artifacts and
    // an independently selected book key and certificate digest.
    let certificate_path = f.dir.join("same-unit.certificate");
    let (status, _) = run_many(
        &f.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            certificate_path.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 0);
    let certificate =
        fa::ReportCertificate::decode(&std::fs::read(&certificate_path).unwrap()).unwrap();
    let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
    let key = {
        let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
        book.checkpoint_public_key()
    };
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let bundle = f.dir.join("same-unit.fab");
    let receipt = f.dir.join("same-unit.receipt");
    ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            certificate_path.to_str().unwrap(),
            "--out",
            bundle.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
        ],
    );
    let verified = fa_verify::report::verify_report_expected(
        &std::fs::read(&bundle).unwrap(),
        &[key],
        None,
        Some(&std::fs::read(&receipt).unwrap()),
        Some(&certificate.digest),
    )
    .unwrap();
    assert_eq!(verified.output, certificate.output);
    assert!(verified.functional_trial_balance.is_some());
}

#[test]
fn manual_fx_intent_plans_and_commits_its_retained_exact_valuation() {
    let f = Fixture::new();
    let rate = f.rate(
        "manual-spot",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    let intent = f.intent("manual-sale", text(data(&rate), "oid"), "SpotClose");
    let plan = f.dir.join("manual-sale.plan").display().to_string();
    let before = head(&f.book);
    let asserted = ok(
        &f.book,
        &[
            "document",
            "attest",
            "manual",
            "--intent",
            &intent,
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "Declared synthetic transaction; no real invoice or market-rate assurance is claimed.",
            "--plan-out",
            &plan,
        ],
    );
    assert_eq!(text(&asserted, "event"), "attestation_recorded");
    assert_eq!(text(data(&asserted), "claim"), "ManualAssertion");
    assert_eq!(head(&f.book), before + 1);

    let commit = ["commit", "--plan", &plan, "--grant", "read"];
    let posted = ok(&f.book, &commit);
    let vid = text(data(&posted), "vid");
    let entry = f.entry(vid);
    let units = fa_money::UnitRegistry::embedded().unwrap();
    let native = fa_money::Amount::new(units.lookup("EUR").unwrap(), 10_000);
    let valued = fa_money::Amount::new(units.lookup("USD").unwrap(), 11_000);
    assert_eq!(entry.proposal.legs.len(), 2);
    assert!(
        entry
            .proposal
            .legs
            .iter()
            .all(|leg| leg.amount == native && leg.base_amount == Some(valued))
    );
    let totals = entry.proposal.base_totals.as_ref().unwrap();
    assert_eq!((totals.debits, totals.credits), (11_000, 11_000));
    assert_eq!(totals.fx_law_oid, fa::FxLawId::SpotClose.oid());
    let activity = f.activity();
    assert_eq!(integer(data(&activity), "entries"), 1);
    assert_eq!(
        text(data(&activity).get("totals").unwrap(), "debits"),
        "110.00 USD"
    );

    let before_retry = head(&f.book);
    let retried = ok(&f.book, &commit);
    assert_eq!(text(data(&retried), "vid"), vid);
    assert_eq!(
        data(&retried).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), before_retry);
}

/// A rate says what a euro was worth, not that a sale took place (fa-j1ou).
#[test]
fn a_foreign_sale_whose_only_paper_is_a_rate_is_refused() {
    let f = Fixture::new();
    let customer = f.file(
        "customer.json",
        r#"{"code":"CUST","kind":"Customer","name":"Foreign customer"}"#,
    );
    ok(&f.book, &["party", "add", &customer]);
    let rate = f.rate("spot", "spot_close", "2026-03-05", "11", "10", "HalfEven");
    let rate_oid = text(data(&rate), "oid");
    let rate_ref = format!("D:{rate_oid}");
    let intent = f.intent("sale", rate_oid, "SpotClose");
    let invoice = [
        "invoice",
        "--party",
        "CUST",
        "--number",
        "INV-1",
        "--date",
        "2026-03-05",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        r#"amount="10.00 EUR""#,
        "--fx-rate",
        &rate_ref,
    ];
    for command in [&["post", "--intent", &intent][..], &invoice[..]] {
        let before = head(&f.book);
        let (status, refused) = run(&f.book, command, None);
        assert_eq!(status, 3, "{}", refused.render());
        let refused = data(&refused);
        assert_eq!(text(refused, "refusal_id"), "FA-REF-080");
        let message = text(refused, "message");
        assert!(message.contains("a Rate document says"), "{message}");
        assert_eq!(head(&f.book), before, "a refused sale wrote to the book");

        // With the paper of the sale beside the rate it posts.
        let mut documented = command.to_vec();
        documented.extend(["--evidence", f.evidence.as_str()]);
        let posted = ok(&f.book, &documented);
        let vid = text(data(&posted), "vid");
        let explained = ok(&f.book, &["explain", "evidence", vid]);
        let explained = data(&explained);
        assert_eq!(explained.get("satisfied"), Some(&Json::Bool(true)));
        let accepted = explained.get("accepted_kinds").unwrap().render();
        assert!(accepted.contains(r#""Receipt""#), "{accepted}");
        assert!(!accepted.contains(r#""Rate""#), "{accepted}");
        let mut counted: Vec<_> = explained
            .get("documents")
            .and_then(Json::as_arr)
            .unwrap()
            .iter()
            .map(|cited| {
                (
                    text(cited, "kind"),
                    cited.get("counts_toward_minimum") == Some(&Json::Bool(true)),
                )
            })
            .collect();
        counted.sort_unstable();
        assert_eq!(counted, [("Rate", false), ("Receipt", true)]);
    }
}

#[test]
fn manual_fx_intent_refuses_a_post_only_token_before_disclosing_the_book() {
    let f = Fixture::new();
    let rate = f.rate(
        "manual-denied",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    let intent = std::fs::read_to_string(f.intent(
        "manual-denied-sale",
        text(data(&rate), "oid"),
        "SpotClose",
    ))
    .unwrap();
    let poster = LaunchAuthority::new(
        f.book.clone(),
        None,
        "manual-post-only",
        LaunchProfile::Preparer,
        &["post"],
    )
    .unwrap();
    let before = head(&f.book);
    let (status, denied) = bound(
        &poster,
        &[
            "document",
            "attest",
            "manual",
            "--intent",
            "-",
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "Declared synthetic authority probe; no transaction should be recorded.",
        ],
        Some(&intent),
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(text(data(&denied), "message").contains("read"));
    assert_eq!(denied.get("book"), Some(&Json::Null));
    assert_eq!(denied.get("coordinate"), Some(&Json::Null));
    assert_eq!(head(&f.book), before);
}

#[test]
fn foreign_receipt_relief_is_derived_partial_final_reversed_and_retry_safe() {
    let (f, invoice, rate) = settlement_fixture();
    let receipt_args = |number: &str, foreign: &str, cash: &str| -> Vec<String> {
        [
            "receipt",
            "--party",
            "CUST",
            "--number",
            number,
            "--date",
            "2026-03-06",
            "--cash",
            "1100",
            "--receivable",
            "1200",
            "--amount",
            cash,
            "--applies",
            &format!("{invoice}:0={foreign}"),
            "--fx-rate",
            &rate,
            "--conversion",
            "3900",
            "--realized-fx",
            "4900",
            "--evidence",
            &f.evidence,
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    };
    let plan_path = f.dir.join("receipt.plan").display().to_string();
    let mut first = receipt_args("partial", "333.33 EUR", "366.66 USD");
    first.extend(["--dry-run".into(), "--plan-out".into(), plan_path.clone()]);
    let planned = ok(
        &f.book,
        &first.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(text(&planned, "event"), "plan");
    // Plan §5.2: relief, cash and realized gain, each against conversion.
    assert_eq!(rows(data(&planned), "legs").len(), 6);
    let commit = ["commit", "--plan", &plan_path, "--grant", "read"];
    let first_post = ok(&f.book, &commit);
    let first_vid = text(data(&first_post), "vid");
    let first_entry = f.entry(first_vid);
    let applied = first_entry
        .proposal
        .legs
        .iter()
        .find(|leg| !leg.settles.is_empty())
        .unwrap();
    assert_eq!(applied.amount.mantissa, 33_333);
    assert_eq!(applied.base_amount.unwrap().mantissa, 35_000);
    assert_eq!(
        applied.settles[0].target.vid,
        VId(u128::from_str_radix(&invoice, 16).unwrap())
    );
    let before_retry = head(&f.book);
    let retried = ok(&f.book, &commit);
    assert_eq!(text(data(&retried), "vid"), first_vid);
    assert_eq!(head(&f.book), before_retry);

    let last = receipt_args("final", "666.67 EUR", "733.34 USD");
    let final_post = ok(
        &f.book,
        &last.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let final_entry = f.entry(text(data(&final_post), "vid"));
    let final_relief = final_entry
        .proposal
        .legs
        .iter()
        .find(|leg| !leg.settles.is_empty())
        .unwrap();
    assert_eq!(final_relief.base_amount.unwrap().mantissa, 70_000);
    let activity = f.activity();
    let net = |code: &str| {
        text(
            rows(data(&activity), "rows")
                .iter()
                .find(|row| text(row, "account") == code)
                .unwrap(),
            "net",
        )
    };
    assert_eq!(net("1200"), "0.00 USD");
    assert_eq!(net("3900"), "0.00 USD");
    assert_eq!(net("1100"), "1100.00 USD");
    assert_eq!(net("4900"), "-50.00 USD");

    ok(
        &f.book,
        &[
            "reverse",
            first_vid,
            "--reason",
            "WrongAmount",
            "--evidence",
            &f.evidence,
        ],
    );
    let replacement = receipt_args("reapplied", "333.33 EUR", "366.66 USD");
    let reapplied = ok(
        &f.book,
        &replacement.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let restored = f.entry(text(data(&reapplied), "vid"));
    let relief = restored
        .proposal
        .legs
        .iter()
        .find(|leg| !leg.settles.is_empty())
        .unwrap();
    assert_eq!(relief.base_amount.unwrap().mantissa, 35_000);
    ok(&f.book, &["verify", "open-items"]);
    ok(&f.book, &["verify", "fx-conversion"]);
}

#[test]
fn foreign_receipt_refuses_unexplained_cash_and_incomplete_route_without_posting() {
    let (f, invoice, rate) = settlement_fixture();
    let before = head(&f.book);
    let (status, refusal) = run(
        &f.book,
        &[
            "receipt",
            "--party",
            "CUST",
            "--number",
            "wrong-cash",
            "--date",
            "2026-03-06",
            "--cash",
            "1100",
            "--receivable",
            "1200",
            "--amount",
            "1099.00 USD",
            "--applies",
            &format!("{invoice}:0=1000.00 EUR"),
            "--fx-rate",
            &rate,
            "--conversion",
            "3900",
            "--realized-fx",
            "4900",
            "--evidence",
            &f.evidence,
        ],
        None,
    );
    assert_ne!(status, 0, "{}", refusal.render());
    assert_eq!(head(&f.book), before);
    let (status, refusal) = run(
        &f.book,
        &[
            "receipt",
            "--party",
            "CUST",
            "--number",
            "missing-route",
            "--date",
            "2026-03-06",
            "--cash",
            "1100",
            "--receivable",
            "1200",
            "--amount",
            "1100.00 USD",
            "--applies",
            &format!("{invoice}:0=1000.00 EUR"),
            "--fx-rate",
            &rate,
            "--evidence",
            &f.evidence,
        ],
        None,
    );
    assert_eq!(status, 2, "{}", refusal.render());
    assert_eq!(head(&f.book), before);
}

#[test]
fn exact_fx_dry_run_commits_its_saved_plan_and_retries_without_new_publication() {
    let f = Fixture::new();
    let rate = f.rate(
        "planned",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    let path = f.intent("planned-sale", text(data(&rate), "oid"), "SpotClose");
    let plan_file = f.dir.join("sale.plan").display().to_string();
    let before = head(&f.book);
    let plan = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &path,
            "--evidence",
            &f.evidence,
            "--dry-run",
            "--plan-out",
            &plan_file,
        ],
    );
    assert_eq!(head(&f.book), before);
    assert!(
        plan.get("next_actions")
            .unwrap()
            .render()
            .contains("--grant 'read'")
    );
    let committed = ok(
        &f.book,
        &["commit", "--plan", &plan_file, "--grant", "read"],
    );
    assert_eq!(
        f.entry(text(data(&committed), "vid"))
            .proposal
            .base_totals
            .unwrap()
            .debits,
        11_000
    );
    let after = head(&f.book);
    let retry = ok(
        &f.book,
        &["commit", "--plan", &plan_file, "--grant", "read"],
    );
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), after);
}

#[test]
fn wrong_date_purpose_missing_or_untyped_rate_and_caller_base_values_never_post() {
    let f = Fixture::new();
    let good = f.rate("good", "spot_close", "2026-03-05", "11", "10", "HalfEven");
    let wrong_date = f.rate("old", "spot_close", "2026-03-04", "11", "10", "HalfEven");
    let average = f.rate(
        "average",
        "period_average",
        "2026-03-31",
        "11",
        "10",
        "HalfEven",
    );
    let wrong_rounding = f.rate("half-up", "spot_close", "2026-03-05", "11", "10", "HalfUp");
    let absent = "00".repeat(32);
    for (key, oid) in [
        ("wrong-date", text(data(&wrong_date), "oid")),
        ("wrong-purpose", text(data(&average), "oid")),
        ("wrong-rounding", text(data(&wrong_rounding), "oid")),
        ("missing-rate", absent.as_str()),
        ("wrong-kind", f.evidence.as_str()),
    ] {
        let path = f.intent(key, oid, "SpotClose");
        let before = head(&f.book);
        let (status, refused) = run(
            &f.book,
            &["post", "--intent", &path, "--evidence", &f.evidence],
            None,
        );
        assert_ne!(status, 0, "{}", refused.render());
        assert_eq!(head(&f.book), before, "{key} published an entry");
    }
    let oid = text(data(&good), "oid");
    let valid = std::fs::read_to_string(f.intent("tampered", oid, "SpotClose")).unwrap();
    for (name, source) in [
        (
            "base-total",
            valid.replacen("\"legs\":", "\"base_totals\":{},\"legs\":", 1),
        ),
        (
            "base-leg",
            valid.replacen(
                "\"side\":\"debit\"",
                "\"side\":\"debit\",\"base_amount\":\"999.00 USD\"",
                1,
            ),
        ),
        (
            "inline-rate",
            valid.replacen(
                "\"law\":\"SpotClose\"",
                "\"law\":\"SpotClose\",\"rate_num\":\"999\"",
                1,
            ),
        ),
        (
            "duplicate-law",
            valid.replacen(
                "\"law\":\"SpotClose\"",
                "\"law\":\"SpotClose\",\"law\":\"PeriodAverage\"",
                1,
            ),
        ),
    ] {
        let path = f.file(&format!("{name}.json"), &source);
        let before = head(&f.book);
        let (status, refused) = run(
            &f.book,
            &["post", "--intent", &path, "--evidence", &f.evidence],
            None,
        );
        assert_eq!(status, 2, "{name}: {}", refused.render());
        assert_eq!(head(&f.book), before);
    }
    // The same retained average rate succeeds only under its own law.
    f.post(&f.intent("average-sale", text(data(&average), "oid"), "PeriodAverage"));
    assert_eq!(
        text(data(&f.activity()).get("totals").unwrap(), "debits"),
        "110.00 USD"
    );
}

#[test]
fn conversion_residual_stays_in_the_converted_leg_and_reversal_preserves_it() {
    let f = Fixture::new();
    let rate = f.rate("round", "spot_close", "2026-03-05", "1", "2", "HalfEven");
    let oid = text(data(&rate), "oid");
    let path = f.file("split-cent.json", &format!(r#"{{"effective_date":"2026-03-05","idempotency_key":"split-cent","legs":[{{"side":"debit","account":"1000","amount":"0.03 EUR"}},{{"side":"debit","account":"1200","amount":"0.03 EUR"}},{{"side":"credit","account":"4000","amount":"0.06 EUR"}}],"fx":{{"law":"SpotClose","rates":["{oid}"]}}}}"#));
    let posted = f.post(&path);
    let vid = text(data(&posted), "vid");
    let original = f.entry(vid);
    let native = &original.proposal;
    assert_eq!(native.legs.len(), 3, "no native rounding plug");
    assert_eq!(
        (native.unit_totals[0].debits, native.unit_totals[0].credits),
        (6, 6)
    );
    let base = native.base_totals.as_ref().unwrap();
    assert_eq!((base.debits, base.credits), (4, 4));
    assert_eq!(base.residual.unwrap().leg_ordinal, 2);
    assert_eq!(base.residual.unwrap().amount.mantissa, 1);
    assert_eq!(native.legs[2].base_amount.unwrap().mantissa, 4);
    let original_prefix = integer(data(&posted), "recorded_at").to_string();
    let reversed = ok(&f.book, &["reverse", vid, "--reason", "WrongAccount"]);
    let reversal = f.entry(text(data(&reversed), "vid"));
    assert_eq!(reversal.proposal.base_totals.as_ref(), Some(base));
    assert!(
        reversal
            .proposal
            .evidence
            .iter()
            .any(|evidence| evidence.role == 3 && evidence.document_oid == base.rate_doc_oids[0])
    );
    for (old, undo) in native.legs.iter().zip(&reversal.proposal.legs) {
        assert_eq!(old.amount, undo.amount);
        assert_eq!(old.base_amount, undo.base_amount);
        assert_ne!(old.side, undo.side);
    }
    let activity = f.activity();
    assert!(
        rows(data(&activity), "rows")
            .iter()
            .all(|row| text(row, "net") == "0.00 USD")
    );
    let historical = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &original_prefix,
        ],
    );
    assert_eq!(
        text(data(&historical).get("totals").unwrap(), "debits"),
        "0.04 USD"
    );

    let rewrite = f.file("rewrite-reversal.json", &format!(r#"{{"class":"Reversal","effective_date":"2026-03-05","idempotency_key":"rewrite-fx","reverses":"{vid}","reason":"WrongAccount","fx":{{"law":"SpotClose","rates":["{oid}"]}}}}"#));
    let before = head(&f.book);
    assert_eq!(run(&f.book, &["post", "--intent", &rewrite], None).0, 2);
    assert_eq!(head(&f.book), before);
}

fn assert_inherited_reversal(target: &Entry, reversal: &Entry) {
    assert_eq!(reversal.proposal.class, fa_model::EntryClass::REVERSAL);
    assert_eq!(reversal.proposal.legs.len(), target.proposal.legs.len());
    assert_eq!(reversal.proposal.base_totals, target.proposal.base_totals);
    assert_eq!(reversal.proposal.supersession.len(), 1);
    assert_eq!(
        reversal.proposal.supersession[0].target.entry_digest,
        target.entry_digest
    );
    assert_eq!(
        reversal.proposal.supersession[0].kind,
        fa_model::SupersessionKind::Reverses
    );
    let rate_evidence = |entry: &Entry| {
        entry
            .proposal
            .evidence
            .iter()
            .filter(|evidence| evidence.role == fa_journal::fx::RATE_EVIDENCE_ROLE)
            .copied()
            .collect::<Vec<_>>()
    };
    assert_eq!(rate_evidence(target).len(), 1);
    assert_eq!(rate_evidence(reversal), rate_evidence(target));
    for (original, reversed) in target.proposal.legs.iter().zip(&reversal.proposal.legs) {
        let mut expected = original.clone();
        expected.side = match original.side {
            fa_money::Side::Debit => fa_money::Side::Credit,
            fa_money::Side::Credit => fa_money::Side::Debit,
        };
        assert_eq!(
            reversed, &expected,
            "only the side changes, including the residual leg's valuation"
        );
    }
}

fn functional_nets(report: &Json) -> BTreeMap<&str, &str> {
    rows(data(report), "rows")
        .iter()
        .map(|row| (text(row, "account"), text(row, "net")))
        .collect()
}

#[test]
fn later_date_and_period_reversals_preserve_original_fx_basis_and_residual_through_the_cli() {
    for (law, purpose, rate_date) in [
        ("SpotClose", "spot_close", "2026-03-05"),
        ("PeriodAverage", "period_average", "2026-03-31"),
    ] {
        for (reverse_date, reverse_period) in
            [("2026-03-06", "FY2026-P03"), ("2026-04-06", "FY2026-P04")]
        {
            let f = Fixture::new();
            ok(&f.book, &["period", "open", "FY2026-P04"]);
            let rate = f.rate("recognition-rate", purpose, rate_date, "1", "2", "HalfEven");
            let oid = text(data(&rate), "oid");
            let source = f.file("valued-source.json", &format!(r#"{{"effective_date":"2026-03-05","idempotency_key":"valued-source","legs":[{{"side":"debit","account":"1000","amount":"0.03 EUR"}},{{"side":"debit","account":"1200","amount":"0.03 EUR"}},{{"side":"credit","account":"4000","amount":"0.06 EUR"}}],"fx":{{"law":"{law}","rates":["D:{oid}"]}}}}"#));
            let posted = f.post(&source);
            let vid = text(data(&posted), "vid");
            let original = f.entry(vid);
            let base = original.proposal.base_totals.as_ref().unwrap();
            assert_eq!((base.debits, base.credits), (4, 4));
            assert_eq!(base.residual.unwrap().leg_ordinal, 2);
            assert_eq!(base.residual.unwrap().amount.mantissa, 1);
            assert_eq!(
                original
                    .proposal
                    .legs
                    .iter()
                    .map(|leg| leg.base_amount.unwrap().mantissa)
                    .collect::<Vec<_>>(),
                vec![2, 2, 4]
            );
            let source_prefix = integer(data(&posted), "recorded_at").to_string();
            // A different later quote cannot change the cost being reversed.
            f.rate(
                "later-market",
                "spot_close",
                reverse_date,
                "9",
                "1",
                "HalfEven",
            );
            let reverse_args = [
                "reverse",
                vid,
                "--reason",
                "WrongAccount",
                "--effective",
                reverse_date,
            ];
            let reversed = ok(&f.book, &reverse_args);
            assert_eq!(text(&reversed, "event"), "reversed");
            assert_eq!(text(data(&reversed), "period"), reverse_period);
            let reverse_vid = text(data(&reversed), "vid");
            let reversal = f.entry(reverse_vid);
            assert_eq!(reversal.proposal.effective_date.render(), reverse_date);
            assert_inherited_reversal(&original, &reversal);

            let zero = ok(&f.book, &["tb", "--functional", "--as-of", reverse_date]);
            assert_eq!(integer(data(&zero), "entries"), 2);
            assert_eq!(
                functional_nets(&zero),
                BTreeMap::from([
                    ("1000", "0.00 USD"),
                    ("1200", "0.00 USD"),
                    ("4000", "0.00 USD")
                ]),
                "{law}, reversal {reverse_date}"
            );
            for side in ["debits", "credits"] {
                assert_eq!(text(data(&zero).get("totals").unwrap(), side), "0.08 USD");
            }
            let historical = ok(
                &f.book,
                &[
                    "tb",
                    "--functional",
                    "--as-of",
                    reverse_date,
                    "--as-known-at",
                    &source_prefix,
                ],
            );
            assert_eq!(integer(data(&historical), "entries"), 1);
            assert_eq!(
                functional_nets(&historical),
                BTreeMap::from([
                    ("1000", "0.02 USD"),
                    ("1200", "0.02 USD"),
                    ("4000", "-0.04 USD")
                ]),
            );
            if reverse_period == "FY2026-P04" {
                // Period activity keeps the correction in April while stock
                // nets it against the March source across the period boundary.
                let march = f.activity();
                assert_eq!(functional_nets(&march), functional_nets(&historical));
                let april = ok(
                    &f.book,
                    &["tb", "--functional", "--activity", "--period", "FY2026-P04"],
                );
                assert_eq!(
                    functional_nets(&april),
                    BTreeMap::from([
                        ("1000", "-0.02 USD"),
                        ("1200", "-0.02 USD"),
                        ("4000", "0.04 USD")
                    ]),
                );
            }

            // A reversal of the reversal inherits the original March basis,
            // even though its immediate target has a later effective date.
            let restored = ok(
                &f.book,
                &[
                    "reverse",
                    reverse_vid,
                    "--reason",
                    "WrongAccount",
                    "--effective",
                    "2026-04-08",
                ],
            );
            let reinstated = f.entry(text(data(&restored), "vid"));
            assert_inherited_reversal(&reversal, &reinstated);
            assert_eq!(reinstated.proposal.legs, original.proposal.legs);
            assert_eq!(
                reinstated.proposal.base_totals,
                original.proposal.base_totals
            );
            let stock = ok(&f.book, &["tb", "--functional", "--as-of", "2026-04-08"]);
            assert_eq!(integer(data(&stock), "entries"), 3);
            assert_eq!(functional_nets(&stock), functional_nets(&historical));
            for side in ["debits", "credits"] {
                assert_eq!(text(data(&stock).get("totals").unwrap(), side), "0.12 USD");
            }
            let before_retry = head(&f.book);
            let retry = ok(&f.book, &reverse_args);
            assert_eq!(text(&retry, "event"), "recorded");
            assert_eq!(text(data(&retry), "vid"), reverse_vid);
            assert_eq!(
                integer(data(&retry), "recorded_at"),
                integer(data(&reversed), "recorded_at")
            );
            assert_eq!(head(&f.book), before_retry);
            assert_eq!(f.entry(vid), original);
            assert_eq!(f.entry(reverse_vid), reversal);
        }
    }
}

#[test]
fn functional_activity_requires_its_explicit_scope_and_refuses_unvalued_foreign_entries() {
    let f = Fixture::new();
    let before = head(&f.book);
    let stock = ok(&f.book, &["tb", "--functional", "--period", "FY2026-P03"]);
    assert_eq!(text(&stock, "event"), "functional_stock_balance");
    assert_eq!(text(data(&stock), "scope"), "stock");
    assert_eq!(text(data(&stock), "effective_through"), "2026-03-31");
    assert_eq!(head(&f.book), before);
    for selection in [
        vec!["--functional"],
        vec![
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--fiscal-year",
            "2026",
        ],
        vec![
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--summary",
        ],
        vec![
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-of",
            "2026-03-05",
        ],
        vec!["--functional", "--activity", "--fiscal-year", "not-a-year"],
        // A restatement view fixes known-at, including for functional
        // reports; it cannot silently ignore another coordinate selector.
        vec![
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-currently-stated",
            "--as-known-at",
            "1",
        ],
        vec![
            "--functional",
            "--period",
            "FY2026-P03",
            "--as-currently-stated",
            "--as-originally-reported",
        ],
        vec![
            "--functional",
            "--period",
            "FY2026-P03",
            "--as-issued-to",
            "unregistered-audience",
        ],
        vec![
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-reported-in",
            "C:invalid",
        ],
    ] {
        let mut args = vec!["tb"];
        args.extend(selection);
        let (status, output) = run(&f.book, &args, None);
        assert_eq!(status, 2, "{}", output.render());
        assert_eq!(head(&f.book), before);
    }
    // One period's functional activity is certifiable (its registered usage,
    // fa-3ock): the report and its retained certificate, one publication.
    let (status, certified) = run_many(
        &f.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--certify",
        ],
        None,
    );
    assert_eq!(status, 0, "{certified:?}");
    assert_eq!(certified.len(), 2, "{certified:?}");
    assert_eq!(text(&certified[1], "event"), "report_certificate");
    assert_eq!(head(&f.book), before + 1);
    let unvalued = older_book::post_unvalued(
        &f.book,
        ("unvalued", "2026-03-05"),
        &f.evidence,
        None,
        &[
            ("debit", "1000", "100.00 EUR"),
            ("credit", "4000", "100.00 EUR"),
        ],
    );
    let after = head(&f.book);
    let (status, refused) = run(
        &f.book,
        &["tb", "--functional", "--activity", "--period", "FY2026-P03"],
        None,
    );
    assert_ne!(status, 0, "{}", refused.render());
    assert!(refused.render().contains(&unvalued), "{}", refused.render());
    assert_eq!(head(&f.book), after);
    let historical = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &before.to_string(),
        ],
    );
    assert_eq!(
        text(data(&historical).get("totals").unwrap(), "debits"),
        "0.00 USD"
    );
}

#[test]
fn functional_activity_values_base_currency_at_par_and_excludes_opening_periods() {
    let f = Fixture::new();
    let path = f.file("dollars.json", r#"{"effective_date":"2026-03-05","idempotency_key":"dollars","legs":[{"side":"debit","account":"1100","amount":"25.00 USD"},{"side":"credit","account":"4100","amount":"25.00 USD"}]}"#);
    f.post(&path);
    assert_eq!(
        text(data(&f.activity()).get("totals").unwrap(), "debits"),
        "25.00 USD"
    );
    ok(&f.book, &["period", "open", "FY2026-P04"]);
    let april = ok(
        &f.book,
        &["tb", "--functional", "--activity", "--period", "FY2026-P04"],
    );
    assert_eq!(
        text(data(&april).get("totals").unwrap(), "debits"),
        "0.00 USD"
    );
    assert_eq!(integer(data(&april), "entries"), 0);
    let stock = ok(&f.book, &["tb", "--period", "FY2026-P04"]);
    let dollar = rows(data(&stock), "unit_totals")
        .iter()
        .find(|row| text(row, "unit") == "USD")
        .unwrap();
    assert_eq!(text(dollar, "debits"), "25.00 USD");
}

#[test]
fn a_known_at_bounded_token_reads_its_functional_prefix_but_never_head() {
    let f = Fixture::new();
    let rate = f.rate("pinned", "spot_close", "2026-03-05", "11", "10", "HalfEven");
    let posted = f.post(&f.intent("pinned-sale", text(data(&rate), "oid"), "SpotClose"));
    let pin = integer(data(&posted), "recorded_at").to_string();
    let token = f.dir.join("pinned.token").display().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "fx-pinned-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--known-at-most",
            &pin,
            "--out",
            &token,
        ],
    );
    let before = head(&f.book);
    let historical = ok(
        &f.book,
        &[
            "--token",
            &token,
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &pin,
        ],
    );
    assert_eq!(integer(data(&historical), "known_at").to_string(), pin);
    assert_eq!(
        text(data(&historical).get("totals").unwrap(), "debits"),
        "110.00 USD"
    );
    let (status, denied) = run(
        &f.book,
        &[
            "--token",
            &token,
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P03",
        ],
        None,
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(text(data(&denied), "message").contains("known_at"));
    // Expanding a fiscal year enumerates the current calendar. A bounded
    // token must be refused before it can distinguish a populated year from
    // an absent one, even when the report itself requests its allowed prefix.
    for year in ["2026", "2025"] {
        for activity in [false, true] {
            let mut args = vec![
                "--token",
                &token,
                "tb",
                "--functional",
                "--fiscal-year",
                year,
                "--as-known-at",
                &pin,
            ];
            if activity {
                args.push("--activity");
            }
            let (status, denied) = run(&f.book, &args, None);
            assert_eq!(status, 7, "{args:?}: {}", denied.render());
            assert!(text(data(&denied), "message").contains("known_at"));
        }
    }
    assert_eq!(
        head(&f.book),
        before + access_events_since(&f.book, before),
        "only the token session's AccessEvents were written"
    );
}

fn bound(authority: &LaunchAuthority, args: &[&str], input: Option<&str>) -> (u8, Json) {
    let mut argv: Vec<_> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--json".into());
    let (status, captured) = fa_with_authority(
        &argv,
        Files {
            cwd: None,
            stdin: input.map_or(Stdin::Missing, |value| {
                Stdin::Forwarded(value.as_bytes().to_vec())
            }),
        },
        authority,
        true,
    );
    let lines: Vec<_> = captured.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{captured:?}");
    fa_cli::verbs::registry()
        .unwrap()
        .check_line(lines[0])
        .unwrap();
    (status, json::parse(lines[0]).unwrap())
}

#[test]
fn authenticated_upload_grade_and_file_confinement_survive_fx_intake() {
    let f = Fixture::new();
    let source = f.rate_source("agent", "spot_close", "2026-03-05", "11", "10", "HalfEven");
    let agent = LaunchAuthority::new(
        f.book.clone(),
        None,
        "fx-agent",
        LaunchProfile::Agent,
        &["read", "post"],
    )
    .unwrap();
    let (status, added) = bound(
        &agent,
        &["fx", "rate", "add", "--from-json", "-"],
        Some(&source),
    );
    assert_eq!(status, 0, "{}", added.render());
    assert_eq!(text(data(&added), "grade"), "AgentUpload");
    let before = head(&f.book);
    let (status, repeated) = run(
        &f.book,
        &["fx", "rate", "add", "--from-json", "-"],
        Some(&source),
    );
    assert_eq!(status, 0, "{}", repeated.render());
    assert_eq!(text(data(&repeated), "grade"), "AgentUpload");
    assert_eq!(head(&f.book), before);
    let reader = LaunchAuthority::new(
        f.book.clone(),
        None,
        "fx-reader",
        LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let (status, denied) = bound(
        &reader,
        &["fx", "rate", "add", "--from-json", "/absent/rate.json"],
        None,
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(!denied.render().contains("No such file"));
    let path = f.file("host-rate.json", &source);
    let (status, refused) = bound(&agent, &["fx", "rate", "add", "--from-json", &path], None);
    assert_eq!(status, 2, "{}", refused.render());
    assert!(refused.render().contains("host filesystem path"));
    assert_eq!(head(&f.book), before);

    let forged = source.replacen("\"source\":", "\"grade\":\"HumanUpload\",\"source\":", 1);
    let (status, refused) = bound(
        &agent,
        &["fx", "rate", "add", "--from-json", "-"],
        Some(&forged),
    );
    assert_eq!(status, 2, "{}", refused.render());
    assert_eq!(head(&f.book), before);

    // An authenticated preparer with Post but without Read cannot use FX
    // intake references to observe even the book's current coordinate.
    let poster = LaunchAuthority::new(
        f.book.clone(),
        None,
        "fx-post-only",
        LaunchProfile::Preparer,
        &["post"],
    )
    .unwrap();
    let intent =
        std::fs::read_to_string(f.intent("not-readable", text(data(&added), "oid"), "SpotClose"))
            .unwrap();
    let (status, denied) = bound(&poster, &["post", "--intent", "-"], Some(&intent));
    assert_eq!(status, 7, "{}", denied.render());
    assert_eq!(denied.get("book"), Some(&Json::Null));
    assert_eq!(denied.get("coordinate"), Some(&Json::Null));
    assert_eq!(head(&f.book), before);
}

/// Rewrite the committed entry `target`'s payload through the substrate,
/// sealing `edit`'s proposal so its digests match (a planted defect only
/// recomputation can find), in a book created with development keys `seed`.
fn rewrite_entry(
    book: &Path,
    seed: u8,
    target: VId,
    edit: impl FnOnce(&mut fa_model::EntryPayload),
) {
    use fa_model::symbols::{property, relation};
    use fgdb_types::CanonicalScalar;
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .build()
        .expect("runtime");
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let ctx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
    let keys = fgdb::DatabaseKeys::new(
        [seed; 32],
        fgdb_types::ids::DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
        [seed.wrapping_add(2); 32],
    );
    let mut db = runtime
        .block_on(async { fgdb::Database::open(&ctx.commit(), &book.join("store"), keys).await })
        .expect("reopen the store through the substrate");
    let row = db.vertex(target).expect("read").expect("the entry");
    let raw = match fa_journal::rows::prop(&row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice().to_vec(),
        other => panic!("unexpected payload property: {other:?}"),
    };
    let entry = Entry::decode(&raw).expect("decode entry");
    let mut proposal = entry.proposal;
    edit(&mut proposal);
    let forged = proposal
        .seal(entry.approvals, entry.plan_certificate)
        .expect("seal the rewritten entry");
    let mut batch = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    for (property, bytes) in [
        (property::FA_PAYLOAD, forged.encode().expect("encode entry")),
        (property::FA_DIGEST, forged.entry_digest.to_vec()),
        (property::PROPOSAL_DIGEST, forged.proposal_digest.to_vec()),
    ] {
        batch.set_vertex_property(
            target,
            property,
            Some(CanonicalScalar::bytes(bytes).expect("scalar")),
        );
    }
    runtime
        .block_on(async { db.write(&ctx.commit(), batch).await })
        .expect("commit the planted rewrite");
}

/// One functional currency per group, with foreign transactions valued at
/// their retained rates: capital, eliminations and NCI all reconcile in USD.
#[test]
fn functional_consolidation_replays_exact_valuations_and_refuses_unvalued_or_rewritten_sources() {
    const SEED: u8 = 0x69;
    let f = Fixture::build_with_group(Some(SEED), true);
    ok(&f.book, &["period", "open", "FY2026-P02"]);
    for (owned, pct) in [("S1", "4/5"), ("S2", "1/1")] {
        ok(
            &f.book,
            &[
                "party",
                "relate",
                "P",
                owned,
                "--kind",
                "owns",
                "--basis",
                "equity_voting",
                "--valid-from",
                "2026-01-01",
                "--pct",
                pct,
            ],
        );
    }
    let february = f.rate(
        "group-capital",
        "spot_close",
        "2026-02-01",
        "5",
        "4",
        "HalfEven",
    );
    let march = f.rate(
        "group-trading",
        "spot_close",
        "2026-03-10",
        "6",
        "5",
        "HalfEven",
    );
    let february_rate = text(data(&february), "oid");
    let march_rate = text(data(&march), "oid");
    let post = |key: &str, date: &str, legs: &[(&str, &str, &str, &str)], rate: Option<&str>| {
        let legs = legs.iter().map(|(side, account, amount, entity)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}","entity":"{entity}"}}"#)
        }).collect::<Vec<_>>().join(",");
        let fx = rate.map_or_else(String::new, |oid| {
            format!(r#", "fx":{{"law":"SpotClose","rates":["D:{oid}"]}}"#)
        });
        let path = f.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{legs}]{fx}}}"#
            ),
        );
        f.post(&path)
    };
    post(
        "group-usd-capital",
        "2026-02-01",
        &[
            ("debit", "1100", "1000.00 USD", "P"),
            ("credit", "3000", "1000.00 USD", "P"),
            ("debit", "1500", "700.00 USD", "P"),
            ("credit", "1100", "700.00 USD", "P"),
            ("debit", "1100", "200.00 USD", "S2"),
            ("credit", "3000", "200.00 USD", "S2"),
        ],
        None,
    );
    // S1's EUR 500 capital is USD 625: P's USD 500 is exactly its 80%.
    // February's EUR 10 sale contributes USD 12.50 to stock, not March income.
    post(
        "group-eur-capital",
        "2026-02-01",
        &[
            ("debit", "1000", "510.00 EUR", "S1"),
            ("credit", "3010", "500.00 EUR", "S1"),
            ("credit", "4000", "10.00 EUR", "S1"),
        ],
        Some(february_rate),
    );
    let trade = post(
        "group-eur-trade",
        "2026-03-10",
        &[
            ("debit", "1000", "80.00 EUR", "S1"),
            ("debit", "5100", "20.00 EUR", "S1"),
            ("credit", "4000", "100.00 EUR", "S1"),
        ],
        Some(march_rate),
    );
    post(
        "group-eur-fee",
        "2026-03-10",
        &[
            ("debit", "1300", "10.00 EUR", "P"),
            ("credit", "4300", "10.00 EUR", "P"),
            ("debit", "5300", "10.00 EUR", "S1"),
            ("credit", "2300", "10.00 EUR", "S1"),
        ],
        Some(march_rate),
    );
    post(
        "group-usd-loss",
        "2026-03-10",
        &[
            ("debit", "5000", "25.00 USD", "S2"),
            ("credit", "1100", "25.00 USD", "S2"),
        ],
        None,
    );

    // Native-unit consolidation cannot match a USD investment to EUR capital.
    let (status, native) = run(&f.book, &["consolidate", "--period", "FY2026-P03"], None);
    assert_eq!(status, 3, "{}", native.render());
    assert_eq!(text(data(&native), "refusal_id"), "FA-REF-194");
    let command = ["consolidate", "--functional", "--period", "FY2026-P03"];
    let before = head(&f.book);
    let report = ok(&f.book, &command);
    assert_eq!(head(&f.book), before, "reporting never posts a conversion");
    assert_eq!(text(&report, "event"), "consolidation_run");
    assert_eq!(text(data(&report), "base_unit"), "USD");
    assert_eq!(
        text(data(&report), "valuation_basis"),
        "retained-base-amounts"
    );
    assert_eq!(data(&report).get("functional"), Some(&Json::Bool(true)));
    let amount = |report: &Json, statement: &str, line: &str| -> String {
        let statement = data(report).get(statement).unwrap();
        assert!(
            rows(statement, "lines")
                .iter()
                .all(|line| text(line, "unit") == "USD")
        );
        let line = rows(statement, "lines")
            .iter()
            .find(|row| text(row, "code") == line)
            .unwrap();
        rows(line, "amounts")[0].as_str().unwrap().to_string()
    };
    for (statement, line, expected) in [
        ("balance_sheet", "assets", "1208.50 USD"),
        ("balance_sheet", "liabilities", "0.00 USD"),
        ("balance_sheet", "total_equity", "1208.50 USD"),
        ("balance_sheet", "balance_check", "0.00 USD"),
        ("income_statement", "revenue", "120.00 USD"),
        ("income_statement", "expense", "65.80 USD"),
        ("income_statement", "net_income", "54.20 USD"),
    ] {
        assert_eq!(
            amount(&report, statement, line),
            expected,
            "{statement}/{line}"
        );
    }
    let equity = rows(data(&report), "equity");
    assert_eq!(equity.len(), 1);
    for (field, expected) in [
        ("parent_total_equity", "1012.00 USD"),
        ("subsidiaries_total_equity", "896.50 USD"),
        ("equity_eliminations", "-844.30 USD"),
        ("non_controlling_interest_equity", "144.30 USD"),
        ("controlling_interest_equity", "1064.20 USD"),
        ("consolidated_total_equity", "1208.50 USD"),
    ] {
        assert_eq!(text(&equity[0], field), expected, "{field}");
    }
    let legs = |name: &str| {
        let mut legs = rows(data(&report), name)
            .iter()
            .flat_map(|entry| {
                assert_eq!(text(entry, "unit"), "USD");
                rows(entry, "legs").iter().map(|leg| {
                    (
                        text(leg, "entity").to_string(),
                        text(leg, "code").to_string(),
                        text(leg, "debits").to_string(),
                        text(leg, "credits").to_string(),
                    )
                })
            })
            .collect::<Vec<_>>();
        legs.sort();
        legs
    };
    let expected_legs = |items: &[(&str, &str, &str, &str)]| {
        let mut items = items
            .iter()
            .map(|(entity, code, debit, credit)| {
                (
                    entity.to_string(),
                    code.to_string(),
                    format!("{debit} USD"),
                    format!("{credit} USD"),
                )
            })
            .collect::<Vec<_>>();
        items.sort();
        items
    };
    assert_eq!(
        legs("eliminations"),
        expected_legs(&[
            ("P", "1300", "0.00", "12.00"),
            ("P", "4300", "12.00", "0.00"),
            ("S1", "2300", "12.00", "0.00"),
            ("S1", "5300", "0.00", "12.00"),
            ("S1", "3010", "625.00", "0.00"),
            ("P", "1500", "0.00", "500.00"),
            ("S1", "3200", "0.00", "125.00"),
            ("S1", "5900", "19.30", "0.00"),
            ("S1", "3200", "0.00", "19.30"),
            ("S2", "3000", "200.00", "0.00"),
            ("P", "1500", "0.00", "200.00"),
        ])
    );
    assert_eq!(
        legs("income_eliminations"),
        expected_legs(&[
            ("P", "4300", "12.00", "0.00"),
            ("S1", "5300", "0.00", "12.00"),
            ("S1", "5900", "16.80", "0.00"),
            ("S1", "3200", "0.00", "16.80"),
        ])
    );

    let file = f.dir.join("functional-consolidation.cert");
    let mut certify = command.to_vec();
    certify.extend(["--certify", "--certificate-out", file.to_str().unwrap()]);
    let (status, original) = run_many(&f.book, &certify, None);
    assert_eq!(status, 0, "{original:?}");
    assert_eq!(original.len(), 2);
    let certificate = data(&original[1]);
    assert_eq!(
        text(certificate, "output_format"),
        "fa:functional-consolidation:v1"
    );
    let bytes = std::fs::read(&file).unwrap();
    assert!(
        bytes.starts_with(fa::certificate::DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT)
    );
    let decoded = fa::ReportCertificate::decode(&bytes).unwrap();
    assert!(matches!(
        decoded.selection,
        fa::ReportSelection::DeclaredFunctionalConsolidation { .. }
    ));
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
    // Existing v7 artifacts retain the original role-based method and exact
    // retained FX amounts. With no declarations the new residual path agrees.
    let legacy_file = f.dir.join("legacy-functional-consolidation.cert");
    {
        let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
        let mut book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
        // A reopened book's resident window starts after the certified
        // prefix, so a functional report there needs entry births from
        // genesis: since c3041a43 that is certify_report_with_history
        // (FA-REF-134 otherwise), which reads the retained sources.
        let producer = fa_policy::Capability::embedded(VId(1), &["read", "produce"]).unwrap();
        let legacy = book
            .certify_report_with_history(
                VId(1),
                &producer,
                fa::ReportSelection::FunctionalConsolidation {
                    period: "FY2026-P03".to_string(),
                },
                Some(decoded.known_at),
            )
            .unwrap()
            .unwrap();
        let legacy_bytes = legacy.certificate.canonical_bytes().unwrap();
        assert!(
            legacy_bytes.starts_with(fa::certificate::FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT)
        );
        assert_ne!(legacy_bytes, bytes);
        assert_eq!(legacy.certificate.output, decoded.output);
        assert_eq!(
            book.replay_report(
                &read_cap,
                &fa::ReportCertificate::decode(&legacy_bytes).unwrap(),
            )
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
            legacy.certificate.output
        );
        std::fs::write(&legacy_file, legacy_bytes).unwrap();
    }
    let reference = format!("C:{}", text(certificate, "oid"));
    for source in [reference.as_str(), file.to_str().unwrap()] {
        assert_eq!(ok(&f.book, &["replay", source]), original[0]);
    }
    let prefix = decoded.known_at.0.to_string();
    let mut repeated = command.to_vec();
    repeated.extend(["--as-known-at", &prefix, "--certify"]);
    let (status, repeated) = run_many(&f.book, &repeated, None);
    assert_eq!(status, 0, "{repeated:?}");
    assert_eq!(repeated.len(), 2);
    assert_eq!(repeated[0], original[0]);
    assert_eq!(
        text(data(&repeated[1]), "bytes"),
        text(certificate, "bytes")
    );

    f.rate(
        "unused-later-group-quote",
        "spot_close",
        "2026-03-10",
        "9",
        "1",
        "HalfEven",
    );
    let unchanged = ok(&f.book, &command);
    assert_eq!(amount(&unchanged, "balance_sheet", "assets"), "1208.50 USD");
    assert_eq!(
        amount(&unchanged, "income_statement", "net_income"),
        "54.20 USD"
    );
    assert_eq!(
        text(
            data(&ok(&f.book, &["certificate", "status", &reference])),
            "status"
        ),
        "Current"
    );
    post(
        "group-backdated-sale",
        "2026-03-10",
        &[
            ("debit", "1000", "10.00 EUR", "S1"),
            ("credit", "4000", "10.00 EUR", "S1"),
        ],
        Some(march_rate),
    );
    let current = ok(&f.book, &command);
    assert_eq!(amount(&current, "balance_sheet", "assets"), "1220.50 USD");
    assert_eq!(
        amount(&current, "income_statement", "revenue"),
        "132.00 USD"
    );
    assert_eq!(amount(&current, "income_statement", "expense"), "68.20 USD");
    assert_eq!(
        amount(&current, "income_statement", "net_income"),
        "63.80 USD"
    );
    assert_eq!(
        text(
            &rows(data(&current), "equity")[0],
            "non_controlling_interest_equity"
        ),
        "146.70 USD"
    );
    let status = ok(&f.book, &["certificate", "status", &reference]);
    assert_eq!(text(data(&status), "status"), "SupersededBy");
    assert_eq!(rows(data(&status), "later_entries").len(), 1);
    assert_eq!(ok(&f.book, &["replay", &reference]), original[0]);
    assert_eq!(
        data(&ok(&f.book, &["replay", legacy_file.to_str().unwrap()])),
        data(&original[0]),
        "a fresh process still replays v7 after a later backdated posting"
    );

    let unvalued = older_book::post_unvalued(
        &f.book,
        ("group-unvalued", "2026-03-10"),
        &f.evidence,
        Some("S1"),
        &[
            ("debit", "1000", "1.00 EUR"),
            ("credit", "4000", "1.00 EUR"),
        ],
    );
    let before = head(&f.book);
    let refused_file = f.dir.join("unvalued-must-not-certify.cert");
    for extra in [
        Vec::new(),
        vec!["--certificate-out", refused_file.to_str().unwrap()],
    ] {
        let mut args = command.to_vec();
        args.extend(extra);
        let (status, refused) = run_many(&f.book, &args, None);
        assert_ne!(status, 0, "{refused:?}");
        assert_eq!(refused.len(), 1, "no report before the refusal");
        let refused = refused[0].render();
        assert!(refused.contains(&unvalued), "{refused}");
        assert!(!refused_file.exists());
        assert_eq!(head(&f.book), before);
    }
    assert_eq!(
        ok(&f.book, &["replay", file.to_str().unwrap()]),
        original[0]
    );

    // Balanced but false: move one base cent onto the cash debit and revenue
    // credit only. Recomputed entry digests cannot authenticate the valuation.
    let target = VId(u128::from_str_radix(text(data(&trade), "vid"), 16).unwrap());
    let cash = f
        .entry(text(data(&trade), "vid"))
        .proposal
        .legs
        .iter()
        .find(|leg| leg.side == fa_money::Side::Debit && leg.amount.mantissa == 8_000)
        .unwrap()
        .account_ref;
    rewrite_entry(&f.book, SEED, target, |proposal| {
        for leg in &mut proposal.legs {
            if leg.account_ref == cash || leg.side == fa_money::Side::Credit {
                leg.base_amount.as_mut().unwrap().mantissa += 1;
            }
        }
        let totals = proposal.base_totals.as_mut().unwrap();
        totals.debits += 1;
        totals.credits += 1;
    });
    for args in [
        vec!["replay", reference.as_str()],
        vec!["certificate", "status", reference.as_str()],
    ] {
        let (status, refused) = run_many(&f.book, &args, None);
        assert_ne!(status, 0, "{refused:?}");
        assert_eq!(refused.len(), 1);
        assert_eq!(text(&refused[0], "event"), "error");
    }
}

/// A correction is explained in the functional amounts originally retained
/// on each entry, even after a different quote and a cold process reopen.
#[test]
fn functional_statement_trace_preserves_cancelled_activity_and_saved_basis_after_reopen() {
    let f = Fixture::new();
    let first_rate = f.rate(
        "trace-initial",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    f.post(&f.intent(
        "trace-initial-sale",
        text(data(&first_rate), "oid"),
        "SpotClose",
    ));
    let before = head(&f.book);
    let second_rate = f.rate(
        "trace-temporary",
        "spot_close",
        "2026-03-05",
        "6",
        "5",
        "HalfEven",
    );
    let temporary = f.post(&f.intent(
        "trace-temporary-sale",
        text(data(&second_rate), "oid"),
        "SpotClose",
    ));
    ok(
        &f.book,
        &[
            "reverse",
            text(data(&temporary), "vid"),
            "--reason",
            "WrongAccount",
        ],
    );
    let after = head(&f.book);
    let before_text = before.to_string();
    let after_text = after.to_string();
    let sequence = [
        "statement",
        "trace",
        "--functional",
        "--definition",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--before",
        &before_text,
        "--after",
        &after_text,
    ];
    let original_head = head(&f.book);
    let trace = ok(&f.book, &sequence);
    assert_eq!(
        head(&f.book),
        original_head,
        "reading a trace publishes no valuation"
    );
    assert_eq!(text(&trace, "event"), "statement_trace");
    let report = data(&trace);
    assert_eq!(report.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(report, "base_unit"), "USD");
    assert_eq!(text(report, "valuation_basis"), "retained-base-amounts");
    assert_eq!(report.get("had_changes"), Some(&Json::Bool(true)));
    let revenue = rows(report, "lines")
        .iter()
        .find(|line| text(line, "code") == "revenue")
        .unwrap();
    for (field, expected) in [
        ("before", "110.00 USD"),
        ("after", "110.00 USD"),
        ("delta", "0.00 USD"),
    ] {
        assert_eq!(rows(revenue, field)[0].as_str(), Some(expected));
    }
    let publications = rows(report, "publications");
    assert_eq!(publications.len() as i128, after - before);
    for (index, publication) in publications.iter().enumerate() {
        assert_eq!(
            integer(publication, "recorded_at"),
            before + index as i128 + 1
        );
    }
    for expected in ["120.00 USD", "-120.00 USD"] {
        assert!(
            publications
                .iter()
                .any(
                    |publication| rows(publication, "changes").iter().any(|line| {
                        text(line, "code") == "revenue"
                            && rows(line, "delta")[0].as_str() == Some(expected)
                    })
                ),
            "the cancelling movement {expected} must remain visible: {publications:?}"
        );
    }
    assert!(
        publications
            .iter()
            .any(|publication| rows(publication, "entries").is_empty()
                && publication.get("unchanged") == Some(&Json::Bool(true)))
    );

    let file = f.dir.join("functional-trace.cert");
    let mut certify = sequence.to_vec();
    certify.extend(["--certificate-out", file.to_str().unwrap()]);
    let (status, certified) = run_many(&f.book, &certify, None);
    assert_eq!(status, 0, "{certified:?}");
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), report);
    assert_eq!(
        text(data(&certified[1]), "output_format"),
        "fa:functional-statement-trace:v1"
    );
    let bytes = std::fs::read(&file).unwrap();
    let certificate = fa::StatementTraceCertificate::decode(&bytes).unwrap();
    assert!(certificate.uses_functional_valuations());
    assert_eq!(certificate.canonical_bytes().unwrap(), bytes);
    assert_eq!(certificate.sources().len() as i128, after - before + 1);
    let reference = format!("C:{}", text(data(&certified[1]), "oid"));

    let diff_file = f.dir.join("functional-trace-source-diff.cert");
    let mut diff_args = sequence.to_vec();
    diff_args[1] = "diff";
    diff_args.extend(["--certificate-out", diff_file.to_str().unwrap()]);
    let (status, diff) = run_many(&f.book, &diff_args, None);
    assert_eq!(status, 0, "{diff:?}");
    let diff_reference = format!("C:{}", text(data(&diff[1]), "oid"));
    let comparison =
        fa::StatementDiffCertificate::decode(&std::fs::read(&diff_file).unwrap()).unwrap();
    for explicit in [false, true] {
        let path = f
            .dir
            .join(format!("functional-trace-from-diff-{explicit}.cert"));
        let mut args = vec![
            "statement",
            "trace",
            "--from-diff",
            diff_reference.as_str(),
            "--certificate-out",
            path.to_str().unwrap(),
        ];
        if explicit {
            args.push("--functional");
        }
        let (status, from_diff) = run_many(&f.book, &args, None);
        assert_eq!(status, 0, "{from_diff:?}");
        assert_eq!(
            data(&from_diff[0]),
            report,
            "the saved comparison determines the basis"
        );
        let expanded =
            fa::StatementTraceCertificate::decode(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(expanded.output(), certificate.output());
        assert_eq!(expanded.sources().first().unwrap(), comparison.sources().0);
        assert_eq!(expanded.sources().last().unwrap(), comparison.sources().1);
    }

    // New quotes and later backdated activity cannot rewrite an original trace.
    let later_rate = f.rate(
        "trace-later",
        "spot_close",
        "2026-03-05",
        "9",
        "1",
        "HalfEven",
    );
    f.post(&f.intent(
        "trace-later-sale",
        text(data(&later_rate), "oid"),
        "SpotClose",
    ));
    let before_replay = head(&f.book);
    for source in [reference.as_str(), file.to_str().unwrap()] {
        assert_eq!(data(&ok(&f.book, &["replay", source])), report);
    }
    let (status, workpaper) = run_many(&f.book, &["replay", &reference, "--workpaper"], None);
    assert_eq!(status, 0, "{workpaper:?}");
    assert_eq!(workpaper.len(), 2);
    assert_eq!(data(&workpaper[0]), report);
    let manifest = json::parse(text(data(&workpaper[1]), "text").lines().next().unwrap()).unwrap();
    assert_eq!(manifest.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(&manifest, "valuation_basis"), "retained-base-amounts");
    assert_eq!(
        head(&f.book),
        before_replay,
        "historical replay remains read-only"
    );

    // A declared functional request must not silently accept a native bridge.
    let native_file = f.dir.join("native-trace-source-diff.cert");
    let mut native_args = sequence.to_vec();
    native_args[1] = "diff";
    native_args.retain(|arg| *arg != "--functional");
    native_args.extend(["--certificate-out", native_file.to_str().unwrap()]);
    let (status, native) = run_many(&f.book, &native_args, None);
    assert_eq!(status, 0, "{native:?}");
    let native_reference = format!("C:{}", text(data(&native[1]), "oid"));
    let no_output = f.dir.join("mismatched-basis-must-not-exist.cert");
    let before_refusal = head(&f.book);
    let (status, refused) = run_many(
        &f.book,
        &[
            "statement",
            "trace",
            "--functional",
            "--from-diff",
            &native_reference,
            "--certificate-out",
            no_output.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 8, "{refused:?}");
    assert_eq!(refused.len(), 1);
    assert!(!no_output.exists());
    assert_eq!(head(&f.book), before_refusal);
    let reader = LaunchAuthority::new(
        f.book.clone(),
        None,
        "functional-trace-reader",
        LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let (status, denied) = bound(
        &reader,
        &[
            "statement",
            "trace",
            "--functional",
            "--from-diff",
            "-",
            "--certify",
        ],
        Some("malformed certificate bytes"),
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(text(data(&denied), "message").contains("produce"));
    assert_functional_trace_offline(&f, &certificate, &reference, &file);
}

/// Cross the actual producer/recipient boundary with only the exported bytes,
/// an independently selected book key and the original outer certificate pin.
fn assert_functional_trace_offline(
    f: &Fixture,
    certificate: &fa::StatementTraceCertificate,
    reference: &str,
    certificate_file: &Path,
) {
    let key = {
        let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
        book.checkpoint_public_key()
    };
    let checkpoint = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let state = text(data(&checkpoint), "oid");
    let expected = fa_verify::blake3::hex(certificate.digest());
    let key_hex = fa_verify::blake3::hex(&key);
    let original_head = head(&f.book);
    let mut original = None;
    for (index, source) in [reference, certificate_file.to_str().unwrap()]
        .into_iter()
        .enumerate()
    {
        let bundle_file = f.dir.join(format!("functional-trace-{index}.fab"));
        let receipt_file = f.dir.join(format!("functional-trace-{index}.receipt"));
        let produced = ok(
            &f.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                source,
                "--state",
                state,
                "--out",
                bundle_file.to_str().unwrap(),
                "--receipt-out",
                receipt_file.to_str().unwrap(),
            ],
        );
        assert_eq!(text(data(&produced), "scope"), "report");
        let bytes = std::fs::read(&bundle_file).unwrap();
        let receipt = std::fs::read(&receipt_file).unwrap();
        let verified = fa_verify::report::verify_report_expected(
            &bytes,
            &[key],
            None,
            Some(&receipt),
            Some(certificate.digest()),
        )
        .unwrap();
        assert_eq!(verified.output, certificate.output());
        assert_eq!(verified.certificate_digest, *certificate.digest());
        assert_eq!(
            verified.known_at,
            certificate.sources().last().unwrap().known_at.0
        );
        assert!(verified.functional_statement.is_none());
        assert!(verified.statement_diff.is_none());
        let trace = verified.statement_trace.unwrap();
        assert!(matches!(
            trace.summary.valuation,
            fa_verify::report::StatementDiffValuation::Functional { .. }
        ));
        assert_eq!(trace.publications.len() + 1, certificate.sources().len());
        assert!(trace.summary.lines.iter().all(|line| line.delta == [0]));
        for expected_delta in [12000, -12000] {
            assert!(
                trace.publications.iter().any(|publication| publication
                    .changes
                    .iter()
                    .any(|line| { line.code == "revenue" && line.delta == [expected_delta] })),
                "an offsetting original valuation must remain in the portable trace"
            );
        }
        assert!(
            trace
                .publications
                .iter()
                .any(|publication| publication.entries.is_empty())
        );
        let args = [
            "report",
            bundle_file.to_str().unwrap(),
            "--key",
            &key_hex,
            "--receipt",
            receipt_file.to_str().unwrap(),
            "--expect",
            &expected,
            "--json",
        ]
        .map(str::to_string);
        let result = fa_verify::cli::run(&args, &|path| std::fs::read(path));
        assert_eq!(result.exit, 0, "{}{}", result.stdout, result.stderr);
        for expected in [
            "\"report_mode\":\"functional_statement_trace\"",
            "functional_statement_trace_basis",
            "statement_trace_publication",
            "exact Rate subset at every consecutive source frontier",
        ] {
            assert!(
                result.stdout.contains(expected),
                "{expected}: {}",
                result.stdout
            );
        }
        let mut wrong_pin = args;
        wrong_pin[7] = fa_verify::blake3::hex(&certificate.sources().last().unwrap().digest);
        let refused = fa_verify::cli::run(&wrong_pin, &|path| std::fs::read(path));
        assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
        assert!(!refused.stdout.contains("functional_statement_trace_basis"));
        if let Some(original) = &original {
            assert_eq!(&bytes, original);
        } else {
            original = Some(bytes);
        }
    }
    assert_eq!(
        head(&f.book),
        original_head,
        "owner proof export does not modify journal history"
    );
    // The daemon/MCP route forwards canonical input through the shared handler.
    let authority = LaunchAuthority::new(
        f.book.clone(),
        None,
        "functional-trace-exporter",
        LaunchProfile::Agent,
        &["read", "produce"],
    )
    .unwrap();
    let input = fa_verify::blake3::hex(&certificate.canonical_bytes().unwrap());
    let (status, produced) = bound(
        &authority,
        &["bundle", "produce", "--certificate", "-", "--state", state],
        Some(&input),
    );
    assert_eq!(status, 0, "{}", produced.render());
    assert_eq!(
        text(data(&produced), "bytes"),
        fa_verify::blake3::hex(&original.unwrap())
    );
    assert_eq!(access_events_since(&f.book, original_head), 1);
}

#[test]
fn functional_statement_diff_replays_saved_sources_and_exact_base_currency_changes() {
    const SEED: u8 = 0x6a;
    let f = Fixture::build(Some(SEED));
    let certify_source = |name: &str, functional: bool, at: Option<&str>| {
        let path = f.dir.join(format!("{name}.cert"));
        let mut args = vec![
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
            "--certificate-out",
            path.to_str().unwrap(),
        ];
        if functional {
            args.push("--functional");
        }
        if let Some(at) = at {
            args.extend(["--as-known-at", at]);
        }
        let (status, events) = run_many(&f.book, &args, None);
        assert_eq!(status, 0, "{events:?}");
        assert_eq!(events.len(), 2);
        let source = fa::ReportCertificate::decode(&std::fs::read(&path).unwrap()).unwrap();
        let reference = format!("C:{}", text(data(&events[1]), "oid"));
        (events[0].clone(), source, reference, path)
    };

    // Zero monetary totals do not make native and functional questions the
    // same. Native statements additionally contain zero rows for other units.
    let empty_prefix = head(&f.book).to_string();
    let (native_zero, _, native_ref, _) = certify_source("native-zero", false, Some(&empty_prefix));
    let (functional_zero, _, functional_ref, _) =
        certify_source("functional-zero", true, Some(&empty_prefix));
    assert_eq!(
        rows(data(&native_zero), "lines")
            .iter()
            .filter(|line| text(line, "unit") == "USD")
            .collect::<Vec<_>>(),
        rows(data(&functional_zero), "lines")
            .iter()
            .collect::<Vec<_>>()
    );
    assert!(rows(data(&native_zero), "lines").iter().all(|line| {
        rows(line, "amounts").iter().all(|amount| {
            amount
                .as_str()
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .chars()
                .all(|c| c == '0' || c == '.')
        })
    }));
    let before_refusal = head(&f.book);
    let (status, mixed) = run(
        &f.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &native_ref,
            "--after-certificate",
            &functional_ref,
            "--certify",
        ],
        None,
    );
    assert_eq!(status, 8, "{}", mixed.render());
    assert_eq!(head(&f.book), before_refusal);

    let first_rate = f.rate(
        "diff-recognition",
        "spot_close",
        "2026-03-05",
        "11",
        "10",
        "HalfEven",
    );
    let first = f.post(&f.intent("diff-sale", text(data(&first_rate), "oid"), "SpotClose"));
    let (_, before, before_ref, before_file) = certify_source("functional-before", true, None);
    let second_rate = f.rate(
        "diff-adjustment",
        "spot_close",
        "2026-03-05",
        "6",
        "5",
        "HalfEven",
    );
    let adjustment = f.file(
        "diff-backdated.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"diff-backdated","legs":[{{"side":"debit","account":"1000","amount":"10.00 EUR"}},{{"side":"credit","account":"4000","amount":"10.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(data(&second_rate), "oid")
        ),
    );
    f.post(&adjustment);
    let (_, after, after_ref, after_file) = certify_source("functional-after", true, None);

    // A newly available quote is neither endpoint's valuation basis.
    f.rate(
        "diff-unused-quote",
        "spot_close",
        "2026-03-05",
        "9",
        "1",
        "HalfEven",
    );
    let before_seq = before.known_at.0.to_string();
    let after_seq = after.known_at.0.to_string();
    let sequence = [
        "statement",
        "diff",
        "--functional",
        "--definition",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--before",
        &before_seq,
        "--after",
        &after_seq,
    ];
    let check_amounts = |report: &Json| {
        assert_eq!(text(report, "event"), "statement_diff");
        assert_eq!(data(report).get("functional"), Some(&Json::Bool(true)));
        assert_eq!(text(data(report), "base_unit"), "USD");
        assert_eq!(
            text(data(report), "valuation_basis"),
            "retained-base-amounts"
        );
        assert_eq!(data(report).get("amounts_changed"), Some(&Json::Bool(true)));
        assert!(rows(data(report), "mapping_changes").is_empty());
        assert!(
            rows(data(report), "lines")
                .iter()
                .all(|line| text(line, "unit") == "USD")
        );
        for (code, old, new, delta) in [
            ("revenue", "110.00 USD", "122.00 USD", "12.00 USD"),
            ("expense", "0.00 USD", "0.00 USD", "0.00 USD"),
            ("net_income", "110.00 USD", "122.00 USD", "12.00 USD"),
        ] {
            let line = rows(data(report), "lines")
                .iter()
                .find(|line| text(line, "code") == code)
                .unwrap();
            for (field, expected) in [("before", old), ("after", new), ("delta", delta)] {
                let actual = rows(line, field);
                assert_eq!(actual.len(), 1);
                assert_eq!(actual[0].as_str(), Some(expected), "{code}/{field}");
            }
        }
    };
    let before_read = head(&f.book);
    let plain = ok(&f.book, &sequence);
    check_amounts(&plain);
    assert_eq!(
        integer(data(&plain), "before_known_at"),
        i128::from(before.known_at.0)
    );
    assert_eq!(
        integer(data(&plain), "after_known_at"),
        i128::from(after.known_at.0)
    );
    let pair = [
        "statement",
        "diff",
        "--before-certificate",
        before_ref.as_str(),
        "--after-certificate",
        after_ref.as_str(),
    ];
    assert_eq!(
        ok(&f.book, &pair),
        plain,
        "saved functional sources select their own basis"
    );
    let mut through_head = sequence.to_vec();
    *through_head.last_mut().unwrap() = "HEAD";
    check_amounts(&ok(&f.book, &through_head));
    assert_eq!(
        head(&f.book),
        before_read,
        "comparison publishes no valuation or correction"
    );

    let sequence_file = f.dir.join("functional-sequence-diff.cert");
    let mut certified_sequence = sequence.to_vec();
    certified_sequence.extend([
        "--certify",
        "--certificate-out",
        sequence_file.to_str().unwrap(),
    ]);
    let (status, by_sequence) = run_many(&f.book, &certified_sequence, None);
    assert_eq!(status, 0, "{by_sequence:?}");
    assert_eq!(by_sequence.len(), 2);
    assert_eq!(data(&by_sequence[0]), data(&plain));
    assert_eq!(
        text(data(&by_sequence[1]), "output_format"),
        "fa:functional-statement-diff:v1"
    );

    let file = f.dir.join("functional-saved-diff.cert");
    let mut certify_pair = pair.to_vec();
    certify_pair.extend(["--certify", "--certificate-out", file.to_str().unwrap()]);
    let (status, certified) = run_many(&f.book, &certify_pair, None);
    assert_eq!(status, 0, "{certified:?}");
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), data(&plain));
    assert_eq!(
        text(data(&certified[1]), "output_format"),
        "fa:functional-statement-diff:v1"
    );
    let bytes = std::fs::read(&file).unwrap();
    let comparison = fa::StatementDiffCertificate::decode(&bytes).unwrap();
    assert!(comparison.uses_functional_valuations());
    assert_eq!(
        comparison.output_format(),
        "fa:functional-statement-diff:v1"
    );
    assert_eq!(comparison.canonical_bytes().unwrap(), bytes);
    let (old, new) = comparison.sources();
    assert_eq!(
        old.canonical_bytes().unwrap(),
        std::fs::read(&before_file).unwrap()
    );
    assert_eq!(
        new.canonical_bytes().unwrap(),
        std::fs::read(&after_file).unwrap()
    );
    let sequence_comparison =
        fa::StatementDiffCertificate::decode(&std::fs::read(&sequence_file).unwrap()).unwrap();
    assert_eq!(sequence_comparison.sources(), comparison.sources());
    let reference = format!("C:{}", text(data(&certified[1]), "oid"));

    // Every invocation opens a new process, with no warmed native-history
    // cache. Replay must prepare the original entries and Rate documents too.
    let before_replay = head(&f.book);
    for source in [reference.as_str(), file.to_str().unwrap()] {
        assert_eq!(ok(&f.book, &["replay", source]), certified[0]);
    }
    let workpaper = f.dir.join("functional-diff.jsonl");
    let (status, exported) = run_many(
        &f.book,
        &[
            "replay",
            &reference,
            "--workpaper-out",
            workpaper.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 0, "{exported:?}");
    assert_eq!(exported.len(), 2);
    assert_eq!(exported[0], certified[0]);
    assert_eq!(text(&exported[1], "event"), "workpaper_exported");
    assert_eq!(text(data(&exported[1]), "family"), "statement-diff");
    let written = std::fs::read_to_string(&workpaper).unwrap();
    let (status, inline) = run_many(&f.book, &["replay", &reference, "--workpaper"], None);
    assert_eq!(status, 0, "{inline:?}");
    assert_eq!(inline.len(), 2);
    assert_eq!(inline[0], certified[0]);
    assert_eq!(text(data(&inline[1]), "text"), written);
    let workpaper_rows: Vec<_> = written
        .lines()
        .map(|line| json::parse(line).unwrap())
        .collect();
    let usd = fa_money::UnitRegistry::embedded()
        .unwrap()
        .lookup("USD")
        .unwrap();
    let manifest = &workpaper_rows[0];
    assert_eq!(text(manifest, "event"), "manifest");
    assert_eq!(manifest.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(integer(manifest, "base_unit"), i128::from(usd.0));
    assert_eq!(text(manifest, "valuation_basis"), "retained-base-amounts");
    let revenue = workpaper_rows
        .iter()
        .find(|row| text(row, "event") == "line" && text(row, "code") == "revenue")
        .unwrap();
    for (field, expected) in [
        ("before_mantissas", "11000"),
        ("after_mantissas", "12200"),
        ("delta_mantissas", "1200"),
    ] {
        assert_eq!(rows(revenue, field)[0].as_str(), Some(expected));
    }
    assert_eq!(integer(revenue, "unit"), i128::from(usd.0));
    assert_eq!(
        head(&f.book),
        before_replay,
        "replay and workpaper export write no journal entries"
    );

    let reader = LaunchAuthority::new(
        f.book.clone(),
        None,
        "functional-diff-reader",
        LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let (status, read) = bound(&reader, &pair, None);
    assert_eq!(status, 0, "{}", read.render());
    assert_eq!(data(&read), data(&plain));
    let (status, denied) = bound(
        &reader,
        &[
            "statement",
            "diff",
            "--before-certificate",
            "-",
            "--after-certificate",
            &after_ref,
            "--certify",
        ],
        Some("malformed certificate bytes"),
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(text(data(&denied), "message").contains("produce"));
    // fa-7dw: the reader's diff records its access receipt; the refused
    // certification records and writes nothing.
    assert_eq!(access_events_since(&f.book, before_replay), 1);
    assert_eq!(
        head(&f.book),
        before_replay + 1,
        "a reader cannot certify or write through a malformed source"
    );

    // Rehashing a balanced valuation rewrite cannot authenticate either
    // endpoint or a workpaper derived from them.
    let target = VId(u128::from_str_radix(text(data(&first), "vid"), 16).unwrap());
    rewrite_entry(&f.book, SEED, target, |proposal| {
        for leg in &mut proposal.legs {
            leg.base_amount.as_mut().unwrap().mantissa += 1;
        }
        let totals = proposal.base_totals.as_mut().unwrap();
        totals.debits += 1;
        totals.credits += 1;
    });
    let refused_workpaper = f.dir.join("rewritten-source-must-not-export.jsonl");
    for args in [
        vec!["replay", reference.as_str()],
        vec![
            "replay",
            file.to_str().unwrap(),
            "--workpaper-out",
            refused_workpaper.to_str().unwrap(),
        ],
    ] {
        let (status, refused) = run_many(&f.book, &args, None);
        assert_ne!(status, 0, "{refused:?}");
        assert_eq!(
            refused.len(),
            1,
            "neither report nor workpaper precedes failed source verification"
        );
        assert_eq!(text(&refused[0], "event"), "error");
        assert!(!refused_workpaper.exists());
    }
}

/// fa-3ock (plan §6.4, §15.3; FA-INV-01 `base`): `fa verify fx-conversion`
/// recomputes every FX-valued entry from the Rate documents it cites under
/// the law it names, at the head or at an earlier prefix, and a valued
/// Reversal as the exact side-swap of its target. A valuation rewritten
/// in place, still balanced and with matching digests, is caught (exit 8)
/// naming the entry.
#[test]
fn fx_conversion_verification_recomputes_valued_entries_and_catches_a_rewritten_valuation() {
    const SEED: u8 = 0x5f;
    let f = Fixture::build(Some(SEED));
    let none = ok(&f.book, &["verify", "fx-conversion"]);
    assert_eq!(integer(data(&none), "valued_entries"), 0);

    let rate = f.rate("spot", "spot_close", "2026-03-05", "1", "2", "HalfEven");
    let oid = text(data(&rate), "oid").to_string();
    let first = f.post(&f.intent("valued-1", &oid, "SpotClose"));
    let first_vid = text(data(&first), "vid").to_string();
    let prefix = integer(data(&first), "recorded_at").to_string();
    let split = f.file("verify-split.json", &format!(r#"{{"effective_date":"2026-03-05","idempotency_key":"verify-split","legs":[{{"side":"debit","account":"1000","amount":"0.03 EUR"}},{{"side":"debit","account":"1200","amount":"0.03 EUR"}},{{"side":"credit","account":"4000","amount":"0.06 EUR"}}],"fx":{{"law":"SpotClose","rates":["{oid}"]}}}}"#));
    let second = f.post(&split);
    ok(
        &f.book,
        &[
            "reverse",
            text(data(&second), "vid"),
            "--reason",
            "WrongAccount",
        ],
    );

    let verified = ok(&f.book, &["verify", "fx-conversion"]);
    let v = data(&verified);
    assert_eq!(integer(v, "valued_entries"), 3, "{}", verified.render());
    assert_eq!(integer(v.get("by_law").unwrap(), "SpotClose"), 3);
    assert!(rows(v, "drift").is_empty());
    let historical = ok(
        &f.book,
        &["verify", "fx-conversion", "--as-known-at", &prefix],
    );
    assert_eq!(integer(data(&historical), "valued_entries"), 1);
    let (status, refused) = run(
        &f.book,
        &["verify", "fx-conversion", "--period", "FY2026-P03"],
        None,
    );
    assert_eq!(status, 2, "{}", refused.render());

    // Planted: one base cent moved onto both sides of the first entry (it
    // still balances, its digests are recomputed), so only recomputation
    // from the Rate document can see it.
    let target = VId(u128::from_str_radix(&first_vid, 16).unwrap());
    rewrite_entry(&f.book, SEED, target, |proposal| {
        for leg in &mut proposal.legs {
            let base = leg.base_amount.as_mut().expect("a valued leg");
            base.mantissa += 1;
        }
        let totals = proposal.base_totals.as_mut().expect("valued totals");
        totals.debits += 1;
        totals.credits += 1;
    });
    let (status, drift) = run(&f.book, &["verify", "fx-conversion"], None);
    assert_eq!(status, 8, "{}", drift.render());
    let rendered = drift.render();
    assert!(rendered.contains(&first_vid), "{rendered}");
    assert!(rendered.contains("SpotClose"), "{rendered}");
}

/// fa-q3cx (plan §12.4, ASC 830-30 / IAS 21.39): `fa fx translate` folds a
/// EUR-functional book directly from committed entries, translates into USD
/// with retained PeriodClose/PeriodAverage/SpotClose Rate documents, verifies
/// its certificate byte-for-byte, decomposes exact CTA, produces a balanced
/// review-only CTA deconsolidation recycling proposal (`--recycle-cta`) without
/// mutating the book, and refuses missing equity origination dates, missing
/// SpotClose rates, and redacted Rate documents.
#[test]
fn fx_translate_computes_verified_current_rate_translation_cta_and_recycling_plan() {
    let dir = std::env::temp_dir().join(format!("fa-fx-translate-cli-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let book = dir.join(format!("book-{}", head_nonce()));
    let units = fa_money::UnitRegistry::embedded().unwrap();
    let keys = BookKeys::for_development(0x61);
    let created = Book::create_dir(
        &book,
        keys.clone(),
        fa_journal::BookSpec {
            book_id: fa_model::Id128([0x61; 16]),
            name: "Euro Sub".into(),
            base_unit: units.lookup("EUR").unwrap(),
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x61),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    drop(created);

    let write_file = |name: &str, content: &str| -> String {
        let path = book.parent().unwrap().join(format!(
            "{}-{name}",
            book.file_name().unwrap().to_str().unwrap()
        ));
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };

    let chart = write_file(
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"EUR Cash","type":"Asset","unit":"EUR"},
{"code":"2000","name":"EUR Debt","type":"Liability","unit":"EUR"},
{"code":"3000","name":"EUR Share Capital","type":"Equity","unit":"EUR"},
{"code":"3500","name":"USD CTA AOCI","type":"Equity","unit":"USD"},
{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
{"code":"5000","name":"EUR Expense","type":"Expense","unit":"EUR"},
{"code":"7900","name":"USD Disposal Gain Loss","type":"Revenue","unit":"USD"}
]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);

    let ev_path = write_file("ev.txt", "Euro subsidiary transaction evidence");
    let ev = ok(
        &book,
        &[
            "document",
            "add",
            &ev_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let ev_oid = text(data(&ev), "oid").to_string();

    // Capital contribution: Dr Cash 1000 EUR, Cr Share Capital 1000 EUR on 2026-01-01
    let cap_intent = write_file(
        "cap.json",
        r#"{"effective_date":"2026-01-01","idempotency_key":"cap-1","legs":[{"side":"debit","account":"1000","amount":"1000.00 EUR"},{"side":"credit","account":"3000","amount":"1000.00 EUR"}]}"#,
    );
    ok(
        &book,
        &["post", "--intent", &cap_intent, "--evidence", &ev_oid],
    );

    // Operating revenue: Dr Cash 500 EUR, Cr Revenue 500 EUR on 2026-01-15
    let rev_intent = write_file(
        "rev.json",
        r#"{"effective_date":"2026-01-15","idempotency_key":"rev-1","legs":[{"side":"debit","account":"1000","amount":"500.00 EUR"},{"side":"credit","account":"4000","amount":"500.00 EUR"}]}"#,
    );
    ok(
        &book,
        &["post", "--intent", &rev_intent, "--evidence", &ev_oid],
    );

    // Operating expense: Dr Expense 200 EUR, Cr Debt 200 EUR on 2026-01-20
    let exp_intent = write_file(
        "exp.json",
        r#"{"effective_date":"2026-01-20","idempotency_key":"exp-1","legs":[{"side":"debit","account":"5000","amount":"200.00 EUR"},{"side":"credit","account":"2000","amount":"200.00 EUR"}]}"#,
    );
    ok(
        &book,
        &["post", "--intent", &exp_intent, "--evidence", &ev_oid],
    );
    let pre_rates_seq = head(&book).to_string();

    // Retain USD/EUR Rate documents: historical 1.10, average 1.15, closing 1.20
    let add_rate = |name: &str, purpose: &str, as_of: &str, num: &str| -> String {
        let p = write_file(
            &format!("{name}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"100","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1769817600000000000,"purpose":"{purpose}","source":"ecb {name}"}}"#
            ),
        );
        let out = ok(&book, &["fx", "rate", "add", "--from-json", &p]);
        format!("D:{}", text(data(&out), "oid"))
    };
    let hist_rate = add_rate("hist", "spot_close", "2026-01-01", "110");
    let avg_rate = add_rate("avg", "period_average", "2026-01-31", "115");
    let close_rate = add_rate("close", "period_close", "2026-01-31", "120");
    let head_before = head(&book);

    // Positive: translate with CTA deconsolidation recycling proposal.
    // Cash = 1500 EUR @ 1.20 = 1800 USD; Debt = 200 EUR @ 1.20 = 240 USD => Net assets = 1560 USD.
    // Capital = 1000 EUR @ 1.10 = 1100 USD; Net income = 300 EUR @ 1.15 = 345 USD.
    // Non-CTA equity = 1445 USD => Ending CTA = 1560 - 1445 = 115.00 USD!
    // Decomposition: equity spread = 1000*(1.20-1.10) = 100.00 USD; NI spread = 300*(1.20-1.15) = 15.00 USD; opening = 0.00 USD.
    let translated = ok(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--recycle-cta",
            "--cta-account",
            "3500",
            "--disposal-account",
            "7900",
            "--key",
            "recycle-p01",
        ],
    );
    assert_eq!(text(&translated, "event"), "fx_translation_computed");
    let d = data(&translated);
    assert_eq!(d.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(text(d, "total_assets"), "1800.00 USD");
    assert_eq!(text(d, "total_liabilities"), "240.00 USD");
    assert_eq!(text(d, "total_contributed_equity"), "1100.00 USD");
    assert_eq!(text(d, "translated_net_income"), "345.00 USD");
    let cta = d.get("cta_schedule").expect("cta_schedule");
    assert_eq!(text(cta, "opening_net_assets_retranslation"), "0.00 USD");
    assert_eq!(text(cta, "period_net_income_spread"), "15.00 USD");
    assert_eq!(text(cta, "equity_and_dividend_spread"), "100.00 USD");
    assert_eq!(text(cta, "delta_cta_credit"), "115.00 USD");
    assert_eq!(text(cta, "ending_cumulative_cta_credit"), "115.00 USD");
    let recycling = d.get("recycling_proposal").expect("recycling_proposal");
    assert_eq!(text(recycling, "effective_date"), "2026-01-31");
    let legs = rows(recycling, "legs");
    assert_eq!(legs.len(), 2);
    assert_eq!(text(&legs[0], "account"), "3500");
    assert_eq!(text(&legs[0], "side"), "debit");
    assert_eq!(text(&legs[0], "amount"), "115.00 USD");
    assert_eq!(text(&legs[1], "account"), "7900");
    assert_eq!(text(&legs[1], "side"), "credit");
    assert_eq!(text(&legs[1], "amount"), "115.00 USD");
    // Review-only: book head did not advance.
    assert_eq!(head(&book), head_before);

    // Planted negative 1: omitting --equity-date for non-zero equity refuses cleanly.
    let (status, err_eq) = run(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
        ],
        None,
    );
    assert_ne!(status, 0, "{}", err_eq.render());
    assert!(
        err_eq.render().contains("--equity-date"),
        "{}",
        err_eq.render()
    );

    // Planted negative 2: omitting the historical SpotClose rate refuses with FA-REF-110.
    let (status, err_hist) = run(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--equity-date",
            "3000=2026-01-01:current",
        ],
        None,
    );
    assert_eq!(status, 3, "{}", err_hist.render());
    assert!(
        err_hist.render().contains("SpotClose"),
        "{}",
        err_hist.render()
    );

    // Planted negative 3: non-Equity account passed to --retained-earnings is refused.
    let (status, err_re) = run(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--retained-earnings",
            "1000",
        ],
        None,
    );
    assert_eq!(status, 2, "{}", err_re.render());
    assert!(
        err_re.render().contains("not an Equity account"),
        "{}",
        err_re.render()
    );

    // Planted negative 4: identical --cta-account and --disposal-account refuses.
    let (status, err_dup) = run(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--recycle-cta",
            "--cta-account",
            "3500",
            "--disposal-account",
            "3500",
            "--key",
            "same-acct",
        ],
        None,
    );
    assert_eq!(status, 2, "{}", err_dup.render());
    assert!(
        err_dup.render().contains("must be distinct"),
        "{}",
        err_dup.render()
    );

    // Planted negative 5: bitemporal isolation refuses a Rate document recorded after --as-known-at.
    let (status, err_bt) = run(
        &book,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--as-known-at",
            &pre_rates_seq,
        ],
        None,
    );
    assert_eq!(status, 3, "{}", err_bt.render());
    assert!(
        err_bt
            .render()
            .contains("did not exist at recorded sequence"),
        "{}",
        err_bt.render()
    );

    // Bound historical-only reader: stamps the admitted --as-known-at prefix
    // (never a later HEAD), commits an AccessEvent before observing accounts
    // or rates (including when a post-read refusal fires), refuses HEAD
    // without logging access or leaking HEAD, and refuses head+1 rather than
    // accepting the AccessEvent's own sequence.
    let pinned_seq = fgdb_types::CommitSeq(head_before as u64);
    let pinned_str = head_before.to_string();
    let (pinned_authority, open_authority, read_cap) = {
        use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let mut handle = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        let issuer = Capability::embedded(
            fa_model::principal_vid("fx-issuer"),
            &["issue_capability", "read"],
        )
        .unwrap();
        let day = fa_time::DateDay::from_ymd(2026, 1, 31).unwrap();
        let secret_pinned = [0x41; 32];
        let pinned_cap = Capability::new(
            fa_model::principal_vid("fx-pinned-reader"),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .known_at_most(pinned_seq)
        .holder_bound(possession_digest(&secret_pinned));
        handle
            .issue_capability(
                issuer.clone(),
                pinned_cap.clone(),
                day,
                b"issue-fx-pinned-reader",
                "Historical-only FX translation reader",
            )
            .unwrap()
            .unwrap();
        let pinned_token =
            CapabilityToken::new("fx-pinned-reader", pinned_cap, secret_pinned).unwrap();

        let secret_open = [0x42; 32];
        let open_cap = Capability::new(
            fa_model::principal_vid("fx-open-reader"),
            Profile::Human,
            &[Op::Read],
            issuer.holder(),
        )
        .unwrap()
        .holder_bound(possession_digest(&secret_open));
        handle
            .issue_capability(
                issuer.clone(),
                open_cap.clone(),
                day,
                b"issue-fx-open-reader",
                "Unrestricted FX translation reader",
            )
            .unwrap()
            .unwrap();
        let open_token = CapabilityToken::new("fx-open-reader", open_cap, secret_open).unwrap();
        (
            LaunchAuthority::from_token(book.clone(), None, &pinned_token).unwrap(),
            LaunchAuthority::from_token(book.clone(), None, &open_token).unwrap(),
            issuer,
        )
    };
    let after_issue = head(&book);
    assert!(
        after_issue > head_before,
        "issuing capabilities must advance HEAD past pinned_seq"
    );

    // 1. Authorized historical read stamps pinned_seq (not HEAD) and records AccessEvent.
    let (status, bound_ok) = bound(
        &pinned_authority,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--as-known-at",
            &pinned_str,
        ],
        None,
    );
    assert_eq!(status, 0, "{}", bound_ok.render());
    assert_eq!(
        integer(bound_ok.get("coordinate").expect("coordinate"), "known_at"),
        head_before,
        "historical-only FX translation must stamp admitted prefix, never HEAD"
    );
    assert_eq!(head(&book), after_issue + 1);

    // 2. Post-admission refusal (missing --equity-date) still records AccessEvent
    //    because admission precedes observation and access logging precedes reads.
    let before_post_read_err = head(&book);
    let (status, bound_err) = bound(
        &pinned_authority,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--as-known-at",
            &pinned_str,
        ],
        None,
    );
    assert_ne!(status, 0, "{}", bound_err.render());
    assert!(bound_err.render().contains("--equity-date"));
    assert_eq!(
        head(&book),
        before_post_read_err + 1,
        "AccessEvent must commit before translate_fx_period observes ledger balances"
    );
    {
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let handle = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        let events = handle
            .access_log(&read_cap, fgdb_types::CommitSeq(after_issue as u64))
            .unwrap()
            .unwrap();
        assert_eq!(
            events.len(),
            2,
            "both admitted fx translate calls must record AccessEvents"
        );
    }

    // 3. Omitting --as-known-at (HEAD) refuses historical-only capability with
    //    no AccessEvent and no leaked HEAD coordinate.
    let before_denied = head(&book);
    let (status, denied_head) = bound(
        &pinned_authority,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
        ],
        None,
    );
    assert_eq!(status, 7, "{}", denied_head.render());
    assert!(
        matches!(denied_head.get("coordinate"), None | Some(Json::Null)),
        "denied read must not stamp book coordinate: {}",
        denied_head.render()
    );
    assert!(
        matches!(denied_head.get("book"), None | Some(Json::Null)),
        "denied read must not disclose book id: {}",
        denied_head.render()
    );
    assert_eq!(head(&book), before_denied);

    // 4. Future sequence (head + 1) under an unrestricted bound reader refuses
    //    before recording AccessEvent rather than accepting the AccessEvent's seq.
    let future_seq = (before_denied + 1).to_string();
    let (status, denied_future) = bound(
        &open_authority,
        &[
            "fx",
            "translate",
            "--period",
            "FY2026-P01",
            "--reporting-unit",
            "USD",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--equity-date",
            "3000=2026-01-01:current",
            "--as-known-at",
            &future_seq,
        ],
        None,
    );
    assert_eq!(status, 2, "{}", denied_future.render());
    assert!(
        denied_future
            .render()
            .contains("cannot select a future recorded sequence"),
        "{}",
        denied_future.render()
    );
    assert_eq!(head(&book), before_denied);
}

/// fa-q3cx (plan §12.4, ASC 830-10-45-17 / IAS 21.23): `fa fx remeasure`
/// folds foreign-currency record balances from committed entries, remeasures
/// into the book's functional currency using monetary closing, non-monetary
/// historical, historical-cost allocation, and flow average rates, verifies its
/// certificate byte-for-byte, and produces a review-only remeasurement entry
/// proposal (`--plan-entry`) without mutating the book.
#[test]
fn fx_remeasure_computes_verified_temporal_remeasurement_and_entry_plan() {
    let dir = std::env::temp_dir().join(format!("fa-fx-remeasure-cli-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let book = dir.join(format!("book-{}", head_nonce()));
    ok(&book, &["book", "create", "--name", "Temporal Sub"]);

    let write_file = |name: &str, content: &str| -> String {
        let path = book.parent().unwrap().join(format!(
            "{}-{name}",
            book.file_name().unwrap().to_str().unwrap()
        ));
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };

    let chart = write_file(
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"EUR Cash","type":"Asset","unit":"EUR"},
{"code":"1500","name":"EUR Equipment","type":"Asset","unit":"EUR"},
{"code":"3000","name":"EUR Capital","type":"Equity","unit":"EUR"},
{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
{"code":"5100","name":"EUR Depreciation","type":"Expense","unit":"EUR"},
{"code":"1990","name":"USD Remeasurement Adj","type":"Asset","unit":"USD"},
{"code":"7800","name":"USD Remeasurement Gain Loss","type":"Revenue","unit":"USD"}
]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);

    let ev_path = write_file("ev.txt", "Temporal remeasurement evidence");
    let ev = ok(
        &book,
        &[
            "document",
            "add",
            &ev_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let ev_oid = text(data(&ev), "oid").to_string();

    let add_rate = |name: &str, purpose: &str, as_of: &str, num: &str| -> String {
        let p = write_file(
            &format!("{name}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"100","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1769817600000000000,"purpose":"{purpose}","source":"ecb {name}"}}"#
            ),
        );
        let out = ok(&book, &["fx", "rate", "add", "--from-json", &p]);
        format!("D:{}", text(data(&out), "oid"))
    };
    let hist_rate = add_rate("hist", "spot_close", "2026-01-01", "110");
    let avg_rate = add_rate("avg", "period_average", "2026-01-31", "115");
    let close_rate = add_rate("close", "period_close", "2026-01-31", "120");
    let post_rate = add_rate("post15", "spot_close", "2026-01-15", "115");

    // 2026-01-01: Dr Equipment 600 EUR, Dr Cash 400 EUR, Cr Capital 1000 EUR
    let init_intent = write_file(
        "init.json",
        &format!(
            r#"{{"effective_date":"2026-01-01","idempotency_key":"rem-init","legs":[{{"side":"debit","account":"1500","amount":"600.00 EUR"}},{{"side":"debit","account":"1000","amount":"400.00 EUR"}},{{"side":"credit","account":"3000","amount":"1000.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["{hist_rate}"]}}}}"#
        ),
    );
    ok(
        &book,
        &["post", "--intent", &init_intent, "--evidence", &ev_oid],
    );

    // 2026-01-15: Dr Cash 200 EUR, Cr Revenue 200 EUR
    let rev_intent = write_file(
        "rev.json",
        &format!(
            r#"{{"effective_date":"2026-01-15","idempotency_key":"rem-rev","legs":[{{"side":"debit","account":"1000","amount":"200.00 EUR"}},{{"side":"credit","account":"4000","amount":"200.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["{post_rate}"]}}}}"#
        ),
    );
    ok(
        &book,
        &["post", "--intent", &rev_intent, "--evidence", &ev_oid],
    );

    // 2026-01-15: Dr Depreciation 100 EUR, Cr Equipment 100 EUR
    let dep_intent = write_file(
        "dep.json",
        &format!(
            r#"{{"effective_date":"2026-01-15","idempotency_key":"rem-dep","legs":[{{"side":"debit","account":"5100","amount":"100.00 EUR"}},{{"side":"credit","account":"1500","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["{post_rate}"]}}}}"#
        ),
    );
    ok(
        &book,
        &["post", "--intent", &dep_intent, "--evidence", &ev_oid],
    );
    let head_before = head(&book);

    // Cash = 600 EUR @ 1.20 = 720 USD (MonetaryClosing)
    // Equipment = 500 EUR @ 1.10 = 550 USD (NonMonetaryHistorical 2026-01-01)
    // Capital = 1000 EUR @ 1.10 = 1100 USD (NonMonetaryHistorical 2026-01-01)
    // Revenue = 200 EUR @ 1.15 = 230 USD (FlowAverage)
    // Depreciation = 100 EUR @ 1.10 = 110 USD (HistoricalCostAllocation 2026-01-01)
    // BS dr-cr = 720 + 550 - 1100 = 170 USD; pre-FX NI = 230 - 110 = 120 USD
    // Delta remeasurement gain = 170 - 120 = +50.00 USD (credit)!
    let remeasured = ok(
        &book,
        &[
            "fx",
            "remeasure",
            "--period",
            "FY2026-P01",
            "--record-unit",
            "EUR",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--non-monetary",
            "1500=2026-01-01",
            "--non-monetary",
            "3000=2026-01-01",
            "--historical-cost",
            "5100=2026-01-01",
            "--plan-entry",
            "--adjustment-account",
            "1990",
            "--gain-loss-account",
            "7800",
            "--key",
            "remeasure-p01",
        ],
    );
    assert_eq!(text(&remeasured, "event"), "fx_remeasurement_computed");
    let d = data(&remeasured);
    assert_eq!(d.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(text(d, "pre_fx_net_income"), "120.00 USD");
    assert_eq!(text(d, "delta_remeasurement_gain_credit"), "50.00 USD");
    assert_eq!(text(d, "remeasured_net_income"), "170.00 USD");
    let proposal = d.get("entry_proposal").expect("entry_proposal");
    let legs = rows(proposal, "legs");
    assert_eq!(legs.len(), 2);
    assert_eq!(text(&legs[0], "account"), "1990");
    assert_eq!(text(&legs[0], "side"), "debit");
    assert_eq!(text(&legs[0], "amount"), "50.00 USD");
    assert_eq!(text(&legs[1], "account"), "7800");
    assert_eq!(text(&legs[1], "side"), "credit");
    assert_eq!(text(&legs[1], "amount"), "50.00 USD");
    assert_eq!(head(&book), head_before);

    // Planted negative: missing historical SpotClose rate refuses with exit 3.
    let (status, err) = run(
        &book,
        &[
            "fx",
            "remeasure",
            "--period",
            "FY2026-P01",
            "--record-unit",
            "EUR",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--non-monetary",
            "1500=2026-01-01",
            "--non-monetary",
            "3000=2026-01-01",
            "--historical-cost",
            "5100=2026-01-01",
        ],
        None,
    );
    assert_eq!(status, 3, "{}", err.render());
    assert!(err.render().contains("SpotClose"), "{}", err.render());

    // A finer euro from February on changes nothing in January, although the
    // bare code is by then the newer version's too.
    ok(
        &book,
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-02-01",
            "--law",
            "ExactPowerOfTen",
            "--key",
            "finer-euro",
        ],
    );
    let later = ok(
        &book,
        &[
            "fx",
            "remeasure",
            "--period",
            "FY2026-P01",
            "--record-unit",
            "EUR",
            "--closing-rate",
            &close_rate,
            "--average-rate",
            &avg_rate,
            "--historical-rate",
            &hist_rate,
            "--non-monetary",
            "1500=2026-01-01",
            "--non-monetary",
            "3000=2026-01-01",
            "--historical-cost",
            "5100=2026-01-01",
            "--prior-re-source",
            "0.00 EUR",
        ],
    );
    for figure in [
        "pre_fx_net_income",
        "delta_remeasurement_gain_credit",
        "remeasured_net_income",
    ] {
        assert_eq!(text(data(&later), figure), text(d, figure));
    }
    // Nothing in January is in the finer euro, so nothing was converted.
    assert_eq!(data(&later).get("unit_conversions"), Some(&Json::Null));
}

/// fa-nt9x (plan §4.4): the euro gets four places on 1 February. February's
/// remeasurement counts what January left in the old euro at its journaled
/// conversion, and says so; read in the new euro alone it lost the equipment,
/// the capital and 400.00 of the cash, and put the gain at 5.00 USD.
#[test]
fn remeasurement_counts_balances_from_before_a_precision_change() {
    let dir = std::env::temp_dir().join(format!(
        "fa-fx-finer-euro-{}-{}",
        std::process::id(),
        head_nonce()
    ));
    std::fs::create_dir(&dir).unwrap();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Finer Euro Sub"]);
    let write_file = |name: &str, content: &str| -> String {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    let chart = write_file(
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"EUR Cash","type":"Asset","unit":"EUR"},
{"code":"1500","name":"EUR Equipment","type":"Asset","unit":"EUR"},
{"code":"3000","name":"EUR Capital","type":"Equity","unit":"EUR"},
{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
{"code":"1990","name":"USD Remeasurement Adj","type":"Asset","unit":"USD"},
{"code":"7800","name":"USD Remeasurement Gain Loss","type":"Revenue","unit":"USD"}
]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);
    ok(&book, &["period", "open", "FY2026-P02"]);
    let paper = write_file("finer-evidence.txt", "Capital call and February invoice");
    let evidence = ok(
        &book,
        &[
            "document",
            "add",
            &paper,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&evidence), "oid").to_string();
    let add_rate = |purpose: &str, as_of: &str, hundredths: &str, pair: [&str; 2]| -> String {
        let [base, quote] = pair;
        let file = write_file(
            &format!("finer-{purpose}-{as_of}-{base}-{quote}.json"),
            &format!(
                r#"{{"base_unit":"{base}","quote_unit":"{quote}","rate_num":"{hundredths}","rate_den":"100","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1769817600000000000,"purpose":"{purpose}","source":"ecb"}}"#
            ),
        );
        let added = ok(&book, &["fx", "rate", "add", "--from-json", &file]);
        format!("D:{}", text(data(&added), "oid"))
    };
    let post = |key: &str, date: &str, rate: &str, legs: &str| {
        let intent = write_file(
            &format!("finer-{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{legs}],"fx":{{"law":"SpotClose","rates":["{rate}"]}}}}"#
            ),
        );
        ok(
            &book,
            &["post", "--intent", &intent, "--evidence", &evidence],
        );
    };

    let historical = add_rate("spot_close", "2026-01-01", "110", ["USD", "EUR"]);
    post(
        "capital",
        "2026-01-01",
        &historical,
        r#"{"side":"debit","account":"1500","amount":"600.00 EUR"},{"side":"debit","account":"1000","amount":"400.00 EUR"},{"side":"credit","account":"3000","amount":"1000.00 EUR"}"#,
    );
    // February's average is on file from before the change. A rate is per whole
    // euro, so it holds for the finer one too.
    let average = add_rate("period_average", "2026-02-28", "115", ["USD", "EUR"]);
    ok(
        &book,
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-02-01",
            "--law",
            "ExactPowerOfTen",
            "--key",
            "finer-euro",
        ],
    );
    let closing = add_rate("period_close", "2026-02-28", "120", ["USD", "EUR"]);
    let spot = add_rate("spot_close", "2026-02-10", "115", ["USD", "EUR"]);
    post(
        "sale",
        "2026-02-10",
        &spot,
        r#"{"side":"debit","account":"1000","amount":"100.0050 EUR"},{"side":"credit","account":"4000","amount":"100.0050 EUR"}"#,
    );

    let remeasure = |period: &str, record_unit: &str, rates: [&str; 3], more: &[&str]| {
        let [closing, average, historical] = rates;
        let mut args = vec![
            "fx",
            "remeasure",
            "--period",
            period,
            "--record-unit",
            record_unit,
            "--closing-rate",
            closing,
            "--average-rate",
            average,
            "--historical-rate",
            historical,
            "--non-monetary",
            "1500=2026-01-01",
            "--non-monetary",
            "3000=2026-01-01",
            "--plan-entry",
            "--adjustment-account",
            "1990",
            "--gain-loss-account",
            "7800",
            "--key",
            "remeasure-p02",
        ];
        args.extend(more);
        run(&book, &args, None)
    };
    // Cash 500.0050 EUR at 1.20 = 600.01, equipment 600 at 1.10 = 660.00 and
    // capital 1000 at 1.10 = 1100.00, so net assets less capital are 160.01.
    // Revenue 100.0050 EUR at 1.15 = 115.01. The gain is the difference, 45.00:
    // 40.00 on January's cash and 5.00 on February's. The balances count the
    // same whether the rates name the finer euro or the one of their own day.
    let finer = [
        closing.clone(),
        add_rate("period_average", "2026-02-28", "115", ["USD", "EUR@v1"]),
        add_rate("spot_close", "2026-01-01", "110", ["USD", "EUR@v1"]),
    ];
    let of_their_day = [closing, average, historical];
    for rates in [&finer, &of_their_day] {
        let rates = rates.each_ref().map(String::as_str);
        let (status, counted) = remeasure("FY2026-P02", "EUR", rates, &[]);
        assert_eq!(status, 0, "{}", counted.render());
        let figures = data(&counted);
        assert_eq!(figures.get("verified"), Some(&Json::Bool(true)));
        assert_eq!(text(figures, "pre_fx_net_income"), "115.01 USD");
        assert_eq!(
            text(figures, "delta_remeasurement_gain_credit"),
            "45.00 USD"
        );
        assert_eq!(text(figures, "remeasured_net_income"), "160.01 USD");
        let conversions = rows(figures, "unit_conversions");
        assert_eq!(conversions.len(), 1, "{}", counted.render());
        let conversion = &conversions[0];
        assert_eq!(text(conversion, "from_unit"), "EUR@v0");
        assert_eq!(text(conversion, "to_unit"), "EUR@v1");
        assert_eq!(text(conversion, "factor"), "100");
        assert_eq!(text(conversion, "law"), "ExactPowerOfTen");
        assert_eq!(text(conversion, "effective_from"), "2026-02-01");
        let legs = rows(figures.get("entry_proposal").unwrap(), "legs");
        let planned: Vec<(&str, &str, &str)> = legs
            .iter()
            .map(|leg| (text(leg, "account"), text(leg, "side"), text(leg, "amount")))
            .collect();
        assert_eq!(
            planned,
            [
                ("1990", "debit", "45.00 USD"),
                ("7800", "credit", "45.00 USD")
            ]
        );
    }
    let rates = of_their_day.each_ref().map(String::as_str);

    // A carried figure in the old euro is told which one the run is in.
    let old_euro = ["--prior-re-source", "0.00 EUR@v0"];
    let (status, refused) = remeasure("FY2026-P02", "EUR", rates, &old_euro);
    assert_eq!(status, 2, "{}", refused.render());
    assert!(
        refused.render().contains("must be denominated in EUR@v1"),
        "{}",
        refused.render()
    );

    // The old euro cannot state February's sale to its last place.
    let (status, refused) = remeasure("FY2026-P02", "EUR@v0", rates, &[]);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-214");
    assert!(
        text(data(&refused), "fix").contains("--record-unit EUR@v1"),
        "{}",
        refused.render()
    );

    // January's translation into euros is in January's euro: assets of 1100.00
    // USD at 0.80. The finer one has to be asked for.
    let into_euros = [
        add_rate("period_close", "2026-01-31", "80", ["EUR", "USD"]),
        add_rate("period_average", "2026-01-31", "85", ["EUR", "USD"]),
        add_rate("spot_close", "2026-01-01", "90", ["EUR", "USD"]),
    ];
    for (reporting_unit, total_assets) in [("EUR", "880.00 EUR@v0"), ("EUR@v1", "880.0000 EUR@v1")]
    {
        let translated = ok(
            &book,
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                reporting_unit,
                "--closing-rate",
                &into_euros[0],
                "--average-rate",
                &into_euros[1],
                "--historical-rate",
                &into_euros[2],
                "--equity-date",
                "3000=2026-01-01:current",
            ],
        );
        assert_eq!(text(data(&translated), "total_assets"), total_assets);
    }

    // With a third version held in March, the one to ask for is the newest:
    // the second could not state March's sale either.
    ok(
        &book,
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "6",
            "--effective-from",
            "2026-03-01",
            "--law",
            "ExactPowerOfTen",
            "--key",
            "finest-euro",
        ],
    );
    ok(&book, &["period", "open", "FY2026-P03"]);
    let spot = add_rate("spot_close", "2026-03-10", "120", ["USD", "EUR"]);
    post(
        "march-sale",
        "2026-03-10",
        &spot,
        r#"{"side":"debit","account":"1000","amount":"1.000001 EUR"},{"side":"credit","account":"4000","amount":"1.000001 EUR"}"#,
    );
    let closing = add_rate("period_close", "2026-03-31", "120", ["USD", "EUR"]);
    let average = add_rate("period_average", "2026-03-31", "120", ["USD", "EUR"]);
    let rates = [closing.as_str(), &average, rates[2]];
    let (status, refused) = remeasure("FY2026-P03", "EUR@v0", rates, &[]);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-214");
    assert!(
        text(data(&refused), "fix").contains("--record-unit EUR@v2"),
        "{}",
        refused.render()
    );
}

#[test]
fn fx_translate_and_remeasure_refuse_malformed_flags_before_opening_book() {
    let missing_book = PathBuf::from("/nonexistent-fa-fx-fail-fast-book-path");
    let oid_a = format!("D:{}", "11".repeat(32));
    let oid_b = format!("D:{}", "22".repeat(32));
    let oid_c = format!("D:{}", "33".repeat(32));

    let translate_cases: &[(&[&str], &str)] = &[
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--entity",
                "   ",
            ],
            "--entity must not be blank",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--historical-rate",
                &oid_c,
                "--historical-rate",
                &oid_c,
            ],
            "duplicate --historical-rate",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--retained-earnings",
                "3200",
                "--retained-earnings",
                "3200",
            ],
            "duplicate --retained-earnings",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--recycle-cta",
                "--cta-account",
                "3900",
                "--disposal-account",
                "3900",
                "--key",
                "recycle-same",
            ],
            "must be distinct",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "   ",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
            ],
            "--period must not be blank",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--equity-date",
                "3000=2026-01-01",
                "--dividend-account",
                "3000=2026-01-15",
            ],
            "both --equity-date and --dividend-account",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--equity-date",
                "3000=2026-01-01",
                "--retained-earnings",
                "3000",
            ],
            "both --equity-date and --retained-earnings",
        ),
        (
            &[
                "fx",
                "translate",
                "--period",
                "FY2026-P01",
                "--reporting-unit",
                "USD",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--recycle-cta",
                "--cta-account",
                "3900",
                "--disposal-account",
                "7900",
                "--key",
                "   ",
            ],
            "--key must not be blank",
        ),
    ];

    for (args, expected) in translate_cases {
        let (status, err) = run(&missing_book, args, None);
        assert_eq!(
            status,
            2,
            "expected usage exit 2 for {args:?}: {}",
            err.render()
        );
        assert!(
            err.render().contains(expected),
            "expected `{expected}` in {}",
            err.render()
        );
    }

    let remeasure_cases: &[(&[&str], &str)] = &[
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--entity",
                " ",
            ],
            "--entity must not be blank",
        ),
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--non-monetary",
                "1500=2026-01-01",
                "--non-monetary",
                "1500=2026-01-02",
            ],
            "duplicate --non-monetary",
        ),
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--plan-entry",
                "--adjustment-account",
                "1990",
                "--gain-loss-account",
                "1990",
                "--key",
                "rem-same",
            ],
            "must be distinct",
        ),
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--non-monetary",
                "1500=2026-01-01",
                "--historical-cost",
                "1500=2026-01-01",
            ],
            "both --non-monetary and --historical-cost",
        ),
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--non-monetary",
                "3200=2026-01-01",
                "--retained-earnings",
                "3200",
            ],
            "both --non-monetary and --retained-earnings",
        ),
        (
            &[
                "fx",
                "remeasure",
                "--period",
                "FY2026-P01",
                "--record-unit",
                "EUR",
                "--closing-rate",
                &oid_a,
                "--average-rate",
                &oid_b,
                "--plan-entry",
                "--adjustment-account",
                "1990",
                "--gain-loss-account",
                "7800",
                "--key",
                "   ",
            ],
            "--key must not be blank",
        ),
    ];

    for (args, expected) in remeasure_cases {
        let (status, err) = run(&missing_book, args, None);
        assert_eq!(
            status,
            2,
            "expected usage exit 2 for {args:?}: {}",
            err.render()
        );
        assert!(
            err.render().contains(expected),
            "expected `{expected}` in {}",
            err.render()
        );
    }
}

fn head_nonce() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn parse_book_id(book: &Path) -> fa_model::Id128 {
    let info = ok(book, &["book", "info"]);
    let hex_id = text(&info, "book");
    let mut raw = [0_u8; 16];
    for (idx, slot) in raw.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_id[idx * 2..idx * 2 + 2], 16).unwrap();
    }
    fa_model::Id128(raw)
}

#[test]
fn fx_customs_basis_and_purchase_flow_enforce_authority_and_support_confined_drafts() {
    let dir = std::env::temp_dir().join(format!(
        "fa-cli-fx-purchase-{}-{}",
        std::process::id(),
        head_nonce()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let book = dir.join("book");
    let write_file = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    };

    ok(&book, &["book", "create", "--name", "ImporterFX"]);
    let chart_file = write_file(
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash USD","type":"Asset","unit":"USD"},
            {"code":"1010","name":"Cash EUR","type":"Asset","unit":"EUR"},
            {"code":"1350","name":"Supplier Prepayments","type":"Asset","unit":"USD"},
            {"code":"1410","name":"Inventory In Transit","type":"Asset","unit":"USD"},
            {"code":"2010","name":"Accounts Payable EUR","type":"Liability","unit":"EUR"},
            {"code":"2991","name":"FX Conversion Clearing","type":"Equity","unit":"any-currency"}
        ]}"#,
    );
    ok(&book, &["chart", "import", &chart_file]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);

    let inv_file = write_file("supplier-invoice.txt", "Commercial Invoice #INV-2026-01");
    let doc_added = ok(
        &book,
        &[
            "document",
            "add",
            &inv_file,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let doc_oid = format!("D:{}", text(data(&doc_added), "oid"));

    let upload_rate = |fname: &str, num: &str, den: &str, as_of: &str, purpose: &str| {
        let p = write_file(
            fname,
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"{den}","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1700000000000000000,"purpose":"{purpose}","source":"ecb-official"}}"#
            ),
        );
        let ev = ok(&book, &["fx", "rate", "add", "--from-json", &p]);
        format!("D:{}", text(data(&ev), "oid"))
    };
    let customs_rate = upload_rate(
        "rate-customs.json",
        "115",
        "100",
        "2026-03-10",
        "spot_close",
    );
    let prepay_rate = upload_rate("rate-prepay.json", "110", "100", "2026-03-05", "spot_close");
    let recog_rate = upload_rate("rate-recog.json", "120", "100", "2026-03-10", "spot_close");

    // 1. Customs basis derives exact duty-bearing value and writes nothing.
    let head_before = head(&book);
    let customs_json = write_file(
        "customs.json",
        &format!(r#"{{"foreign_invoice":"10000.00 EUR","rate":"{customs_rate}"}}"#),
    );
    let cb = ok(
        &book,
        &["fx", "customs-basis", "--from-json", &customs_json],
    );
    assert_eq!(text(&cb, "event"), "fx_customs_basis");
    let cbd = data(&cb);
    assert_eq!(text(cbd, "customs_value"), "11500.00 USD");
    assert_eq!(
        cbd.get("sets_book_carrying_value"),
        Some(&Json::Bool(false))
    );
    assert_eq!(head(&book), head_before);

    // fa-r8zg.48: a rate for another currency is refused in currency codes.
    let pounds_json = write_file(
        "customs-pounds.json",
        &format!(r#"{{"foreign_invoice":"10000.00 GBP","rate":"{customs_rate}"}}"#),
    );
    let (_, pounds) = run(
        &book,
        &["fx", "customs-basis", "--from-json", &pounds_json],
        None,
    );
    let said = text(data(&pounds), "message");
    assert!(
        said.contains("foreign invoice unit GBP does not match customs rate quote_unit EUR"),
        "{said}"
    );
    assert_eq!(head(&book), head_before);

    // Planted negative: post-only token refuses customs-basis BEFORE reading a nonexistent file.
    let post_only_token = dir.join("post-only.token");
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "post-only-bot",
            "--profile",
            "agent",
            "--op",
            "post",
            "--out",
            post_only_token.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ],
    );
    let (status, err) = run(
        &book,
        &[
            "fx",
            "customs-basis",
            "--from-json",
            dir.join("does-not-exist.json").to_str().unwrap(),
            "--token",
            post_only_token.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 7, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-011");

    // 2. Foreign prepayment: preview -> --dry-run --plan-out -> fa commit --plan.
    let prepay_json = write_file(
        "prepay.json",
        &format!(
            r#"{{"kind":"prepayment","date":"2026-03-05","key":"fx-prepay-1","description":"Advance wire to supplier","evidence":["{doc_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"4000.00 EUR","rate":"{prepay_rate}"}}"#
        ),
    );
    let preview = ok(&book, &["fx", "purchase", "--from-json", &prepay_json]);
    assert_eq!(text(&preview, "event"), "fx_purchase_planned");
    assert_eq!(text(data(&preview), "kind"), "prepayment");
    assert_eq!(text(data(&preview), "carrying_base"), "4400.00 USD");
    assert_eq!(integer(data(&preview), "prepayment_leg_ordinal"), 0);

    let prepay_plan_path = dir.join("prepay.plan");
    let planned = ok(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            &prepay_json,
            "--dry-run",
            "--plan-out",
            prepay_plan_path.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&planned, "event"), "plan");
    let committed_prepay = ok(
        &book,
        &[
            "commit",
            "--plan",
            prepay_plan_path.to_str().unwrap(),
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    assert_eq!(text(&committed_prepay, "event"), "plan_committed");
    let prepay_vid = text(data(&committed_prepay), "vid").to_string();
    let prepay_digest = text(data(&committed_prepay), "entry_digest").to_string();

    // 3. Partially prepaid foreign purchase recognition:
    //    4,000 EUR prepaid @ 1.10 = 4,400 USD + 6,000 EUR unpaid @ 1.20 = 7,200 USD => 11,600 USD!
    let recog_json = write_file(
        "recog.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-1","description":"Container recognition","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"10000.00 EUR","rate":"{recog_rate}","prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
        ),
    );
    let r_preview = ok(&book, &["fx", "purchase", "--from-json", &recog_json]);
    assert_eq!(text(&r_preview, "event"), "fx_purchase_planned");
    let rd = data(&r_preview);
    assert_eq!(text(rd, "kind"), "recognition");
    assert_eq!(text(rd, "prepaid_base"), "4400.00 USD");
    assert_eq!(text(rd, "unpaid_foreign"), "6000.00 EUR");
    assert_eq!(text(rd, "unpaid_base"), "7200.00 USD");
    assert_eq!(text(rd, "carrying_base"), "11600.00 USD");

    let recog_plan_path = dir.join("recog.plan");
    ok(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            &recog_json,
            "--dry-run",
            "--plan-out",
            recog_plan_path.to_str().unwrap(),
        ],
    );
    let committed_recog = ok(
        &book,
        &[
            "commit",
            "--plan",
            recog_plan_path.to_str().unwrap(),
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    assert_eq!(text(&committed_recog, "event"), "plan_committed");

    // 4. Confined post-only Agent token (NO `read`) plans directly into its owned draft,
    //    while whole-book preview refuses before file read, and USD ceiling refusal scrubs amount.
    let book_id = parse_book_id(&book);
    let draft_name = "agent-fx-draft";
    let branch_hex = hex16(&fa_model::draft_branch(book_id, draft_name).0);
    let agent_token = dir.join("agent-fx.token");
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "importer-agent",
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch_hex,
            "--ceiling",
            "50000.00 EUR",
            "--ceiling",
            "100000.00 USD",
            "--out",
            agent_token.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ],
    );
    let capped_token = dir.join("agent-fx-capped.token");
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "importer-agent",
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch_hex,
            "--ceiling",
            "50000.00 EUR",
            "--ceiling",
            "1000.00 USD",
            "--out",
            capped_token.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ],
    );
    ok(
        &book,
        &[
            "draft",
            "new",
            draft_name,
            "--description",
            "Agent FX draft",
            "--token",
            agent_token.to_str().unwrap(),
        ],
    );
    let draft_prepay_body = format!(
        r#"{{"kind":"prepayment","date":"2026-03-05","key":"draft-fx-prepay-1","description":"Agent draft prepay","evidence":["{doc_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"4000.00 EUR","rate":"{prepay_rate}"}}"#
    );
    // Whole-book preview without --draft refuses BEFORE reading/parsing stdin JSON.
    let (status, err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some("{invalid json that must never be parsed"),
    );
    assert_eq!(status, 7, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-011");

    // USD ceiling refusal on confined draft scrubs the derived 4400.00 USD value (no Rate oracle).
    let (status, err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            capped_token.to_str().unwrap(),
        ],
        Some(&draft_prepay_body),
    );
    assert_eq!(status, 7, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-015");
    assert!(
        !err.render().contains("440000"),
        "confined draft ceiling refusal must not leak derived base amount: {}",
        err.render()
    );

    // Uncapped confined Agent plans prepayment into its owned draft without `read`.
    let (status, draft_ev) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&draft_prepay_body),
    );
    assert_eq!(status, 0, "{}", draft_ev.render());
    assert_eq!(text(&draft_ev, "event"), "draft_planned");

    // fa-r8zg.43: its approver reads each foreign leg's value in the book's
    // own currency, and the law that converted it.
    let shown = ok(&book, &["draft", "show", draft_name]);
    let content = data(&shown)
        .get("intents")
        .and_then(Json::as_arr)
        .and_then(|intents| intents[0].get("content"))
        .expect("the planned prepayment");
    let legs = content.get("legs").and_then(Json::as_arr).expect("legs");
    assert!(
        legs.iter()
            .any(|leg| text(leg, "amount") == "4000.00 EUR"
                && text(leg, "base_amount") == "4400.00 USD"),
        "{}",
        shown.render()
    );
    let valuation = content.get("valuation").expect("valuation");
    assert_eq!(text(valuation, "base_unit"), "USD");
    assert!(!text(valuation, "law").is_empty());

    // Confined Agent also plans recognition WITH an open prepayment into its owned draft without `read`,
    // proving both recognition_rate_oid and prepayment_rate_oid authorize via DraftSourceKind::FxRate,
    // while attempting to re-apply the already-settled first prepayment refuses with FA-REF-072.
    let prepay2_json = write_file(
        "prepay-2.json",
        &format!(
            r#"{{"kind":"prepayment","date":"2026-03-05","key":"fx-prepay-2","description":"Second supplier advance","evidence":["{doc_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"4000.00 EUR","rate":"{prepay_rate}"}}"#
        ),
    );
    let prepay2_plan = dir.join("prepay-2.plan");
    ok(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            &prepay2_json,
            "--dry-run",
            "--plan-out",
            prepay2_plan.to_str().unwrap(),
        ],
    );
    let committed_prepay2 = ok(
        &book,
        &[
            "commit",
            "--plan",
            prepay2_plan.to_str().unwrap(),
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    let prepay2_vid = text(data(&committed_prepay2), "vid").to_string();
    let prepay2_digest = text(data(&committed_prepay2), "entry_digest").to_string();

    let closed_prepay_recog = format!(
        r#"{{"kind":"recognition","date":"2026-03-10","key":"draft-fx-recog-closed","description":"Double-apply closed prepayment","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"10000.00 EUR","rate":"{recog_rate}","prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
    );
    let (status, closed_err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&closed_prepay_recog),
    );
    assert_eq!(status, 3, "{}", closed_err.render());
    assert_eq!(text(data(&closed_err), "refusal_id"), "FA-REF-072");

    let draft_recog_body = format!(
        r#"{{"kind":"recognition","date":"2026-03-10","key":"draft-fx-recog-1","description":"Agent draft recog","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"10000.00 EUR","rate":"{recog_rate}","prepayment":{{"prepayment_entry":"E:{prepay2_vid}","prepayment_entry_digest":"{prepay2_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
    );
    let (status, draft_recog_ev) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&draft_recog_body),
    );
    assert_eq!(status, 0, "{}", draft_recog_ev.render());
    assert_eq!(text(&draft_recog_ev, "event"), "draft_planned");

    // 5. Embedded owner can run `fa fx purchase --draft <name>` directly without `--grant read`.
    let owner_draft = "owner-fx-draft";
    ok(
        &book,
        &[
            "draft",
            "new",
            owner_draft,
            "--description",
            "Owner FX draft",
        ],
    );
    let owner_prepay_json = write_file(
        "owner-draft-prepay.json",
        &format!(
            r#"{{"kind":"prepayment","date":"2026-03-05","key":"owner-draft-prepay-1","description":"Owner draft prepay","evidence":["{doc_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"4000.00 EUR","rate":"{prepay_rate}"}}"#
        ),
    );
    let owner_draft_ev = ok(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            &owner_prepay_json,
            "--draft",
            owner_draft,
        ],
    );
    assert_eq!(text(&owner_draft_ev, "event"), "draft_planned");

    // 6. Fully prepaid recognition (`rate: null`) succeeds at historical prepayment basis, while
    //    fabricated or non-Rate `prepayment_rate_oid` refuses EVEN in preview mode.
    let full_prepay_recog = write_file(
        "recog-fully-prepaid.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-full-prepay","description":"Fully prepaid container","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
        ),
    );
    let fp_preview = ok(
        &book,
        &["fx", "purchase", "--from-json", &full_prepay_recog],
    );
    assert_eq!(text(&fp_preview, "event"), "fx_purchase_planned");
    assert_eq!(text(data(&fp_preview), "carrying_base"), "4400.00 USD");
    assert_eq!(text(data(&fp_preview), "unpaid_foreign"), "0.00 EUR");
    assert_eq!(text(data(&fp_preview), "unpaid_base"), "0.00 USD");
    assert_eq!(
        data(&fp_preview).get("payable_leg_ordinal"),
        Some(&Json::Null)
    );

    let missing_rate_recog = write_file(
        "recog-missing-prepay-rate.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-bad-prepay-rate","description":"Missing prepay rate","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"D:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &missing_rate_recog],
        None,
    );
    assert_eq!(status, 3, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-081");

    let non_rate_recog = write_file(
        "recog-non-rate-prepay.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-invoice-as-rate","description":"Invoice OID as prepay rate","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{doc_oid}"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &non_rate_recog],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("canonical Rate evidence"),
        "{}",
        err.render()
    );

    // Non-SpotClose (PeriodAverage) or future-dated (post-recognition) prepayment Rate refuses.
    let avg_rate = upload_rate(
        "rate-period-avg.json",
        "112",
        "100",
        "2026-03-05",
        "period_average",
    );
    let avg_prepay_recog = write_file(
        "recog-avg-prepay-rate.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-avg-prepay","description":"PeriodAverage as prepay rate","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{avg_rate}"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &avg_prepay_recog],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("SpotClose"),
        "{}",
        err.render()
    );

    let future_rate = upload_rate(
        "rate-future-spot.json",
        "125",
        "100",
        "2026-03-20",
        "spot_close",
    );
    let future_prepay_recog = write_file(
        "recog-future-prepay-rate.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-future-prepay","description":"Future spot as prepay rate","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay_vid}","prepayment_entry_digest":"{prepay_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{future_rate}"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &future_prepay_recog],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("cannot post-date")
            && text(data(&err), "message").contains("2026-03-20"),
        "{}",
        err.render()
    );

    // Distorted historical_base (5000.00 USD instead of 4000.00 EUR @ 1.10 = 4400.00 USD) refuses,
    // and under a post-only branch-confined Agent draft, neither expected_base nor retained Rate
    // metadata (as_of, purpose) leaks.
    let distorted_prepay_recog = write_file(
        "recog-distorted-base.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-distorted-base","description":"Distorted historical base","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:{prepay2_vid}","prepayment_entry_digest":"{prepay2_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"5000.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &distorted_prepay_recog],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("does not match foreign_covered")
            && text(data(&err), "message").contains("expected 440000"),
        "{}",
        err.render()
    );

    let distorted_body = std::fs::read_to_string(&distorted_prepay_recog).unwrap();
    let (status, scrubbed_base_err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&distorted_body),
    );
    assert_eq!(status, 2, "{}", scrubbed_base_err.render());
    assert!(
        text(data(&scrubbed_base_err), "message").contains("does not match foreign_covered")
            && !scrubbed_base_err.render().contains("4400"),
        "confined draft historical_base mismatch must not leak retained Rate conversion: {}",
        scrubbed_base_err.render()
    );

    let future_body = std::fs::read_to_string(&future_prepay_recog).unwrap();
    let (status, scrubbed_date_err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&future_body),
    );
    assert_eq!(status, 2, "{}", scrubbed_date_err.render());
    assert!(
        text(data(&scrubbed_date_err), "message").contains("cannot post-date")
            && !scrubbed_date_err.render().contains("2026-03-20"),
        "confined draft post-dated prepayment Rate refusal must not leak Rate as_of: {}",
        scrubbed_date_err.render()
    );

    // Confined draft prepayment & recognition SpotClose checks also scrub retained Rate as_of & purpose.
    let draft_future_prepay_body = format!(
        r#"{{"kind":"prepayment","date":"2026-03-05","key":"draft-prepay-wrong-date","description":"Wrong rate date in confined draft","evidence":["{doc_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"1000.00 EUR","rate":"{future_rate}"}}"#
    );
    let (status, scrubbed_prepay_date_err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&draft_future_prepay_body),
    );
    assert_eq!(status, 2, "{}", scrubbed_prepay_date_err.render());
    assert!(
        text(data(&scrubbed_prepay_date_err), "message")
            .contains("does not match entry effective_date")
            && !scrubbed_prepay_date_err.render().contains("2026-03-20"),
        "confined draft prepayment SpotClose refusal must not leak Rate as_of: {}",
        scrubbed_prepay_date_err.render()
    );

    let draft_avg_recog_body = format!(
        r#"{{"kind":"recognition","date":"2026-03-10","key":"draft-recog-avg-rate","description":"PeriodAverage rate in confined draft","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"1000.00 EUR","rate":"{avg_rate}","prepayment":null}}"#
    );
    let (status, scrubbed_recog_purpose_err) = run(
        &book,
        &[
            "fx",
            "purchase",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&draft_avg_recog_body),
    );
    assert_eq!(status, 2, "{}", scrubbed_recog_purpose_err.render());
    assert!(
        text(data(&scrubbed_recog_purpose_err), "message").contains("purpose = SpotClose")
            && !scrubbed_recog_purpose_err
                .render()
                .contains("period_average"),
        "confined draft recognition SpotClose refusal must not leak Rate purpose: {}",
        scrubbed_recog_purpose_err.render()
    );

    let zero_entry_recog = write_file(
        "recog-zero-entry.json",
        &format!(
            r#"{{"kind":"recognition","date":"2026-03-10","key":"fx-recog-zero-entry","description":"Zero prepayment entry","evidence":["{doc_oid}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"4000.00 EUR","rate":null,"prepayment":{{"prepayment_entry":"E:00000000000000000000000000000000","prepayment_entry_digest":"{prepay2_digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{prepay_rate}"}}}}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["fx", "purchase", "--from-json", &zero_entry_recog],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("non-zero"),
        "{}",
        err.render()
    );

    // 7. Branch-confined post-only token calling `document attest manual` refuses BEFORE
    //    touching a nonexistent `--intent` file and never discloses `book_id`.
    let missing_intent = dir.join("must-never-be-read.json");
    let (status, err) = run(
        &book,
        &[
            "document",
            "attest",
            "manual",
            "--intent",
            missing_intent.to_str().unwrap(),
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "must refuse before reading intent",
            "--token",
            agent_token.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 7, "{}", err.render());
    assert_eq!(
        err.get("book"),
        Some(&Json::Null),
        "pre-file-read branch refusal must not disclose book: {}",
        err.render()
    );
    assert_eq!(
        err.get("coordinate"),
        Some(&Json::Null),
        "pre-file-read branch refusal must not disclose coordinate: {}",
        err.render()
    );
    assert!(
        !text(data(&err), "message").contains("must-never-be-read"),
        "{}",
        err.render()
    );
}

#[test]
fn rule_landed_cost_and_excise_evaluate_backtest_and_capitalize_into_drafts() {
    let dir = std::env::temp_dir().join(format!(
        "fa-cli-landed-cost-{}-{}",
        std::process::id(),
        head_nonce()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let book = dir.join("book");
    let write_file = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    };

    ok(&book, &["book", "create", "--name", "ImporterLC"]);
    let chart_file = write_file(
        "chart.json",
        r#"{"accounts":[
            {"code":"1150","name":"Excise Credit Receivable","type":"Asset","unit":"USD"},
            {"code":"1400","name":"Inventory Lots","type":"Asset","unit":"any"},
            {"code":"1410","name":"Inventory In Transit","type":"Asset","unit":"USD"},
            {"code":"1490","name":"Inventory Quantity Offset","type":"Equity","unit":"SHARE"},
            {"code":"2050","name":"Freight Clearing","type":"Liability","unit":"USD"},
            {"code":"2060","name":"Duty Clearing","type":"Liability","unit":"USD"},
            {"code":"2070","name":"Excise Liability","type":"Liability","unit":"USD"},
            {"code":"5100","name":"Cost of Goods Sold","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&book, &["chart", "import", &chart_file]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    ok(
        &book,
        &[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1400",
            "--law",
            "FIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-01",
            "--key",
            "inventory-policy",
        ],
    );

    let add_doc = |fname: &str, body: &str| {
        let p = write_file(fname, body);
        let added = ok(
            &book,
            &[
                "document",
                "add",
                &p,
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        format!("D:{}", text(data(&added), "oid"))
    };
    let bol_oid = add_doc("bol.txt", "Bill of Lading BOL-100");
    let duty_oid = add_doc("duty.txt", "Customs Entry Summary CBP-7501");
    let excise_oid = add_doc("excise.txt", "Excise Filing EX-100");
    let credit_oid = add_doc("credit.txt", "CBMA Credit Entitlement CR-100");

    // 1. Combined landed-cost + excise evaluation with explicit zero-rate lot + declared credit.
    let eval_json = write_file(
        "lc-eval.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-2026-01",
                "effective_date": "2026-03-10",
                "lots": [
                  {{"lot_code": "LOT-A", "quantity": 100, "weight": 600, "fob_value": "6000.00 USD"}},
                  {{"lot_code": "LOT-B", "quantity": 100, "weight": 400, "fob_value": "4000.00 USD"}}
                ]
              }},
              "rule": {{
                "name": "importer_lc",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [
                  {{
                    "name": "ocean_freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {{"kind": "declared_amount"}},
                    "basis": "weight",
                    "allocation": {{"law": "LargestRemainder"}}
                  }},
                  {{
                    "name": "duty",
                    "kind": "duty",
                    "clearing_account": "2060",
                    "value_spec": {{"kind": "declared_rate", "rounding": "HalfEven"}},
                    "basis": "value",
                    "allocation": {{"law": "LargestRemainder"}}
                  }}
                ]
              }},
              "inputs": [
                {{"component": "ocean_freight", "source_document": "{bol_oid}", "amount": "1000.00 USD"}},
                {{"component": "duty", "source_document": "{duty_oid}", "rate_num": "5", "rate_den": "100", "basis_amount": "10000.00 USD"}}
              ],
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [
                  {{
                    "lot_code": "LOT-A",
                    "taxability": {{"kind": "taxable", "rate_num": "200", "rate_den": "1", "volume_basis": 100, "source_document": "{excise_oid}"}},
                    "entitlement": {{"entitlement_document": "{credit_oid}", "eligible_quantity": 50, "amount": "50.00 USD"}}
                  }},
                  {{
                    "lot_code": "LOT-B",
                    "taxability": {{"kind": "explicit_zero_rate", "source_document": "{excise_oid}", "declaration_note": "Non-excisable accessory"}}
                  }}
                ]
              }},
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "100.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "6000.00 USD",
                "key": "cap-lot-a-1",
                "description": "Capitalize LOT-A acquisition",
                "evidence": ["{bol_oid}", "{duty_oid}", "{excise_oid}"]
              }}
            }}"#
        ),
    );
    let evaluated = ok(&book, &["rule", "landed-cost", "--from-json", &eval_json]);
    assert_eq!(text(&evaluated, "event"), "rule_landed_cost");
    let ed = data(&evaluated);
    // Freight 1000 (600/400) + Duty 500 (300/200) + Excise LOT-A net 150 (200 gross - 50 credit) = 1650.00 USD!
    assert_eq!(text(ed, "total_capitalized"), "1650.00 USD");
    assert!(
        ed.get("capitalized_proposal_digest")
            .and_then(Json::as_str)
            .is_some()
    );
    // Capitalized legs: Dr/Cr 100 SHARE + Dr 1400 7050 USD + Cr 1410 6000 + Cr 2050 600 + Cr 2060 300 + Cr 2070 150 + Dr 1150 50 + Cr 2070 50 = 9 legs!
    let cap_legs = rows(ed, "capitalized_legs");
    assert_eq!(cap_legs.len(), 9);
    assert!(
        cap_legs
            .iter()
            .any(|leg| text(leg, "side") == "debit" && text(leg, "amount") == "7050.00 USD")
    );
    assert!(
        cap_legs
            .iter()
            .any(|leg| text(leg, "side") == "debit" && text(leg, "amount") == "50.00 USD")
    );

    // 2. Plan via --dry-run --plan-out, commit capitalized LOT-A onto governed lot account 1400,
    //    then rehearse FIFO disposal of half (50 SHARE) -> exact relieved COGS = 3525.00 USD!
    let lc_plan_path = dir.join("lc-lot-a.plan");
    let lc_planned = ok(
        &book,
        &[
            "rule",
            "landed-cost",
            "--from-json",
            &eval_json,
            "--dry-run",
            "--plan-out",
            lc_plan_path.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&lc_planned, "event"), "plan");
    let lc_committed = ok(
        &book,
        &[
            "commit",
            "--plan",
            lc_plan_path.to_str().unwrap(),
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    assert_eq!(text(&lc_committed, "event"), "plan_committed");

    let disposed = ok(
        &book,
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "50.000000 SHARE",
            "--quantity-offset",
            "1490",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "dispose-lot-a-half",
            "--evidence",
            &bol_oid,
            "--dry-run",
        ],
    );
    assert_eq!(text(&disposed, "event"), "plan");
    assert!(
        disposed.render().contains("3525.00 USD"),
        "FIFO relief of 50/100 SHARE must relieve half of 7050.00 USD capitalized basis: {}",
        disposed.render()
    );

    // 3. Planted negative: missing taxability declaration refuses with FA-REF-196 (exit 3).
    let bad_excise_json = write_file(
        "lc-missing-tax.json",
        r#"{
          "mode": "evaluate",
          "container": {
            "container_id": "CONT-BAD",
            "effective_date": "2026-03-10",
            "lots": [{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}]
          },
          "excise": {
            "rule": {
              "name": "importer_excise",
              "version": 1,
              "unit": "USD",
              "inventory_account": "1400",
              "lot_dimension": "lot",
              "liability_account": "2070",
              "credit_receivable_account": "1150",
              "treatment": "capitalize",
              "rounding": "HalfEven"
            },
            "inputs": [{"lot_code": "LOT-A", "taxability": null}]
          }
        }"#,
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &bad_excise_json],
        None,
    );
    assert_eq!(status, 3, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-196");

    // 4. Multi-version backtest (both shared `inputs` and per-version `version_inputs`).
    let backtest_json = write_file(
        "lc-backtest.json",
        &format!(
            r#"{{
              "mode": "backtest",
              "container": {{
                "container_id": "CONT-BT",
                "effective_date": "2026-03-10",
                "lots": [
                  {{"lot_code": "LOT-A", "quantity": 100, "weight": 700, "fob_value": "3000.00 USD"}},
                  {{"lot_code": "LOT-B", "quantity": 100, "weight": 300, "fob_value": "7000.00 USD"}}
                ]
              }},
              "rules": [
                {{
                  "name": "lc_cmp",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "components": [{{
                    "name": "freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {{"kind": "declared_amount"}},
                    "basis": "weight",
                    "allocation": {{"law": "LargestRemainder"}}
                  }}]
                }},
                {{
                  "name": "lc_cmp",
                  "version": 2,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "components": [{{
                    "name": "freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {{"kind": "declared_amount"}},
                    "basis": "value",
                    "allocation": {{"law": "EqualSplitResidualFirst"}}
                  }}]
                }}
              ],
              "inputs": [
                {{"component": "freight", "source_document": "{bol_oid}", "amount": "1000.00 USD"}}
              ]
            }}"#
        ),
    );
    let bt = ok(
        &book,
        &["rule", "landed-cost", "--from-json", &backtest_json],
    );
    assert_eq!(text(&bt, "event"), "rule_landed_cost_backtest");
    assert_eq!(integer(data(&bt), "versions_count"), 2);

    let per_version_json = write_file(
        "lc-backtest-per-version.json",
        &format!(
            r#"{{
              "mode": "backtest",
              "container": {{
                "container_id": "CONT-BT-PV",
                "effective_date": "2026-03-10",
                "lots": [
                  {{"lot_code": "LOT-A", "quantity": 100, "weight": 700, "fob_value": "3000.00 USD"}},
                  {{"lot_code": "LOT-B", "quantity": 100, "weight": 300, "fob_value": "7000.00 USD"}}
                ]
              }},
              "rules": [
                {{
                  "name": "lc_pv",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "components": [{{
                    "name": "freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {{"kind": "declared_amount"}},
                    "basis": "weight",
                    "allocation": {{"law": "LargestRemainder"}}
                  }}]
                }},
                {{
                  "name": "lc_pv",
                  "version": 2,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "components": [{{
                    "name": "freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {{"kind": "declared_amount"}},
                    "basis": "value",
                    "allocation": {{"law": "LargestRemainder"}}
                  }}]
                }}
              ],
              "version_inputs": [
                [{{"component": "freight", "source_document": "{bol_oid}", "amount": "1000.00 USD"}}],
                [{{"component": "freight", "source_document": "{bol_oid}", "amount": "1200.00 USD"}}]
              ]
            }}"#
        ),
    );
    let bt_pv = ok(
        &book,
        &["rule", "landed-cost", "--from-json", &per_version_json],
    );
    assert_eq!(text(&bt_pv, "event"), "rule_landed_cost_backtest");
    assert_eq!(integer(data(&bt_pv), "versions_count"), 2);

    // 5. Confined post-only Agent plans capitalized lot acquisition directly into --draft,
    //    while pure evaluation without --draft refuses BEFORE reading a nonexistent file.
    let book_id = parse_book_id(&book);
    let draft_name = "agent-lc-draft";
    let branch_hex = hex16(&fa_model::draft_branch(book_id, draft_name).0);
    let agent_token = dir.join("agent-lc.token");
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "lc-agent",
            "--profile",
            "agent",
            "--op",
            "post",
            "--branch",
            &branch_hex,
            "--out",
            agent_token.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ],
    );
    let (status, err) = run(
        &book,
        &[
            "rule",
            "landed-cost",
            "--from-json",
            "-",
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some("{invalid json that must never be parsed"),
    );
    assert_eq!(status, 7, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-011");

    ok(
        &book,
        &[
            "draft",
            "new",
            draft_name,
            "--description",
            "Agent landed-cost draft",
            "--token",
            agent_token.to_str().unwrap(),
        ],
    );
    let draft_eval_body = std::fs::read_to_string(&eval_json)
        .unwrap()
        .replace("cap-lot-a-1", "cap-lot-a-draft");
    let (status, draft_planned) = run(
        &book,
        &[
            "rule",
            "landed-cost",
            "--from-json",
            "-",
            "--draft",
            draft_name,
            "--token",
            agent_token.to_str().unwrap(),
        ],
        Some(&draft_eval_body),
    );
    assert_eq!(status, 0, "{}", draft_planned.render());
    assert_eq!(text(&draft_planned, "event"), "draft_planned");

    // 6. Strict input validation: stray variant-only fields and capitalize mismatches refuse (exit 2).
    let stray_inputs = write_file(
        "lc-stray-inputs.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-STRAY-1",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}],
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{"lot_code": "LOT-A", "taxability": {{"kind": "explicit_zero_rate", "source_document": "{excise_oid}", "declaration_note": "Zero"}}}}]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &stray_inputs],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("inputs requires `rule`"),
        "{}",
        err.render()
    );

    let stray_alloc_rounding = write_file(
        "lc-stray-alloc-rounding.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-STRAY-2",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "rule": {{
                "name": "lc_stray",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder", "rounding": "HalfEven"}}
                }}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}]
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &stray_alloc_rounding],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("LargestRemainder takes no rounding"),
        "{}",
        err.render()
    );

    let stray_zero_rate = write_file(
        "lc-stray-zero-rate.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-STRAY-3",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{
                  "lot_code": "LOT-A",
                  "taxability": {{"kind": "explicit_zero_rate", "rate_num": "200", "source_document": "{excise_oid}", "declaration_note": "Should refuse stray rate"}}
                }}]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &stray_zero_rate],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("explicit_zero_rate takes no rate_num"),
        "{}",
        err.render()
    );

    let stray_taxable_note = write_file(
        "lc-stray-taxable-note.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-STRAY-4",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{
                  "lot_code": "LOT-A",
                  "taxability": {{"kind": "taxable", "rate_num": "200", "rate_den": "1", "volume_basis": 10, "source_document": "{excise_oid}", "declaration_note": "Stray note"}}
                }}]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &stray_taxable_note],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("taxable takes no declaration_note"),
        "{}",
        err.render()
    );

    // Capitalize validation: inventory account mismatch and currency mismatch on zero-credit lot.
    let bad_inv_cap = write_file(
        "lc-bad-cap-inv.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-CAP-INV",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{"lot_code": "LOT-A", "taxability": {{"kind": "explicit_zero_rate", "source_document": "{excise_oid}", "declaration_note": "Zero"}}}}]
              }},
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1410",
                "quantity_offset_account": "1490",
                "quantity": "10.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "100.00 USD",
                "key": "bad-inv-cap",
                "description": "Wrong inventory account",
                "evidence": ["{excise_oid}"]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &bad_inv_cap],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message")
            .contains("does not match lot `LOT-A` effective excise inventory account `1400`"),
        "{}",
        err.render()
    );

    let bad_unit_cap = write_file(
        "lc-bad-cap-unit.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-CAP-UNIT",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{"lot_code": "LOT-A", "taxability": {{"kind": "explicit_zero_rate", "source_document": "{excise_oid}", "declaration_note": "Zero"}}}}]
              }},
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "10.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "100.00 EUR",
                "key": "bad-unit-cap",
                "description": "Wrong purchase cost currency",
                "evidence": ["{excise_oid}"]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &bad_unit_cap],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message")
            .contains("does not match the landed-cost/excise rule currency `USD`"),
        "{}",
        err.render()
    );

    // Combined landed-cost + capitalizing excise rule disagreeing on lot inventory_account refuses.
    let split_inv_cap = write_file(
        "lc-split-inv-cap.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-CAP-SPLIT-INV",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "rule": {{
                "name": "lc_split",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder"}}
                }}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}],
              "excise": {{
                "rule": {{
                  "name": "importer_excise",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1405",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "capitalize",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{"lot_code": "LOT-A", "taxability": {{"kind": "taxable", "rate_num": "100", "rate_den": "1", "volume_basis": 10, "source_document": "{excise_oid}"}}}}]
              }},
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "10.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "100.00 USD",
                "key": "split-inv-cap",
                "description": "Disagreeing landed vs excise inventory accounts",
                "evidence": ["{bol_oid}", "{excise_oid}"]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &split_inv_cap],
        None,
    );
    assert_eq!(status, 3, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-196");
    assert!(
        text(data(&err), "message").contains("differs from capitalizing excise inventory account"),
        "{}",
        err.render()
    );

    // Expensed excise + credit entitlement combined with `capitalize` emits exact expense,
    // credit-receivable, and liability legs without capitalizing expensed excise onto inventory.
    let exp_excise_cap = write_file(
        "lc-exp-excise-cap.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-EXP-EXCISE",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "rule": {{
                "name": "lc_exp_ex",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder"}}
                }}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}],
              "excise": {{
                "rule": {{
                  "name": "importer_excise_exp",
                  "version": 1,
                  "unit": "USD",
                  "inventory_account": "1400",
                  "lot_dimension": "lot",
                  "liability_account": "2070",
                  "credit_receivable_account": "1150",
                  "treatment": "expense",
                  "expense_account": "5100",
                  "rounding": "HalfEven"
                }},
                "inputs": [{{
                  "lot_code": "LOT-A",
                  "taxability": {{"kind": "taxable", "rate_num": "50", "rate_den": "1", "volume_basis": 10, "source_document": "{excise_oid}"}},
                  "entitlement": {{"entitlement_document": "{credit_oid}", "eligible_quantity": 2, "rate_num": "50", "rate_den": "1"}}
                }}]
              }},
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "10.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "100.00 USD",
                "key": "exp-excise-cap-lot-a",
                "description": "Capitalized freight plus expensed excise with credit",
                "evidence": ["{bol_oid}", "{excise_oid}", "{credit_oid}"]
              }}
            }}"#
        ),
    );
    let exp_eval = ok(
        &book,
        &["rule", "landed-cost", "--from-json", &exp_excise_cap],
    );
    assert_eq!(text(&exp_eval, "event"), "rule_landed_cost");
    let cap_legs = data(&exp_eval)
        .get("capitalized_legs")
        .and_then(Json::as_arr)
        .expect("capitalized_legs");
    // 5 base/landed legs (qty Dr/Cr, inv Dr 110.00, purchase Cr 100.00, freight Cr 10.00)
    // + 3 expensed excise legs (expense Dr 4.00, credit receivable Dr 1.00, liability Cr 5.00).
    assert_eq!(cap_legs.len(), 8, "{}", exp_eval.render());
    let has_leg = |side: &str, amount: &str| {
        cap_legs
            .iter()
            .any(|leg| text(leg, "side") == side && text(leg, "amount") == amount)
    };
    assert!(has_leg("debit", "110.00 USD"), "{}", exp_eval.render());
    assert!(has_leg("debit", "4.00 USD"), "{}", exp_eval.render());
    assert!(has_leg("debit", "1.00 USD"), "{}", exp_eval.render());
    assert!(has_leg("credit", "5.00 USD"), "{}", exp_eval.render());
    let exp_plan = ok(
        &book,
        &[
            "rule",
            "landed-cost",
            "--from-json",
            &exp_excise_cap,
            "--dry-run",
        ],
    );
    assert_eq!(text(&exp_plan, "event"), "plan");

    // Currency unit in `capitalize.quantity` refuses cleanly as a usage error.
    let currency_qty_cap = write_file(
        "lc-currency-qty-cap.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-CUR-QTY",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "rule": {{
                "name": "lc_cur_qty",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder"}}
                }}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}],
              "capitalize": {{
                "lot_code": "LOT-A",
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "10.00 EUR",
                "purchase_cost_account": "1410",
                "purchase_cost": "100.00 USD",
                "key": "cur-qty-cap",
                "description": "Currency quantity must refuse",
                "evidence": ["{bol_oid}"]
              }}
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &currency_qty_cap],
        None,
    );
    assert_eq!(status, 2, "{}", err.render());
    assert!(
        text(data(&err), "message").contains("balanced noncurrency unit"),
        "{}",
        err.render()
    );

    // Lot-level inventory_account override colliding with component clearing_account refuses (FA-REF-196).
    let lot_clearing_collide = write_file(
        "lc-lot-clearing-collide.json",
        &format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-LOT-CLEAR",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "inventory_account": "2050", "quantity": 10, "weight": 10, "fob_value": "100.00 USD"}}]
              }},
              "rule": {{
                "name": "lc_collide",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder"}}
                }}]
              }},
              "inputs": [{{"component": "freight", "source_document": "{bol_oid}", "amount": "10.00 USD"}}]
            }}"#
        ),
    );
    let (status, err) = run(
        &book,
        &["rule", "landed-cost", "--from-json", &lot_clearing_collide],
        None,
    );
    assert_eq!(status, 3, "{}", err.render());
    assert_eq!(text(data(&err), "refusal_id"), "FA-REF-196");
    assert!(
        text(data(&err), "message").contains("collides with component `freight` clearing_account"),
        "{}",
        err.render()
    );
}

/// One EUR invoice, posted to `coded` and followed to its settlement. Both
/// receivables carry an item-revaluation route.
struct ForeignInvoice {
    f: Fixture,
    invoice: String,
}

impl ForeignInvoice {
    fn post(coded: &str) -> Self {
        let f = Fixture::new();
        let chart = f.file(
            "reclass-chart.json",
            r#"{"accounts":[{"code":"1210","name":"EUR Receivable, export","type":"Asset","unit":"EUR"},{"code":"1290","name":"Receivable valuation","type":"Asset","unit":"USD"},{"code":"1291","name":"Export receivable valuation","type":"Asset","unit":"USD"},{"code":"3900","name":"FX conversion","type":"Equity","unit":"any-currency"},{"code":"4700","name":"Unrealized FX","type":"Revenue","unit":"USD"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
        );
        ok(&f.book, &["chart", "import", &chart]);
        ok(&f.book, &["period", "open", "FY2026-P04"]);
        ok(&f.book, &["period", "open", "FY2026-P05"]);
        let party = f.file(
            "customer.json",
            r#"{"code":"CUST","kind":"Customer","name":"Foreign customer"}"#,
        );
        ok(&f.book, &["party", "add", &party]);
        ok(
            &f.book,
            &[
                "fx",
                "routes",
                "set",
                "--route",
                "1200:1290:4700",
                "--route",
                "1210:1291:4700",
                "--effective-from",
                "2026-01-01",
                "--key",
                "receivable-routes",
                "--yes",
            ],
        );
        let spot = f.rate("spot", "spot_close", "2026-03-05", "11", "10", "HalfEven");
        let path = f.file(
            "invoice.json",
            &format!(
                r#"{{"effective_date":"2026-03-05","idempotency_key":"invoice","legs":[{{"side":"debit","account":"{coded}","party":"CUST","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
                text(data(&spot), "oid"),
            ),
        );
        let invoice = text(data(&f.post(&path)), "vid").to_string();
        Self { f, invoice }
    }

    /// Revalue `account`'s open items at `num`/10 USD per EUR.
    fn revalue(&self, account: &str, period: &str, closing: &str, num: &str) -> Json {
        let name = format!("closing-{account}-{closing}");
        let rate = self
            .f
            .rate(&name, "period_close", closing, num, "10", "HalfEven");
        let review = ok(
            &self.f.book,
            &[
                "fx",
                "revalue",
                "--period",
                period,
                "--account",
                account,
                "--rate",
                &format!("D:{}", text(data(&rate), "oid")),
                "--key",
                &name,
                "--allocate-open-items",
                "--review-only",
            ],
        );
        if text(&review, "event") == "fx_revaluation_reviewed" {
            ok(
                &self.f.book,
                &[
                    "fx",
                    "revalue",
                    "--review",
                    text(data(&review), "bytes"),
                    "--digest",
                    text(data(&review), "review_digest"),
                    "--yes",
                ],
            );
        }
        review
    }

    /// Collect the whole invoice at 1.40 USD per EUR on 5 May.
    fn settle(&self, account: &str, item: &str) {
        let rate = self
            .f
            .rate("cash", "settlement", "2026-05-05", "14", "10", "HalfEven");
        ok(
            &self.f.book,
            &[
                "receipt",
                "--party",
                "CUST",
                "--number",
                "collected",
                "--date",
                "2026-05-05",
                "--cash",
                "1100",
                "--receivable",
                account,
                "--amount",
                "140.00 USD",
                "--applies",
                &format!("{item}=100.00 EUR"),
                "--fx-rate",
                &format!("D:{}", text(data(&rate), "oid")),
                "--fx-law",
                "SettlementAllocatedCarrying",
                "--conversion",
                "3900",
                "--realized-fx",
                "4900",
                "--evidence",
                &self.f.evidence,
                "--yes",
            ],
        );
    }

    /// Functional net per account, leaving out accounts at zero.
    fn balances(&self, day: &str) -> BTreeMap<String, String> {
        let report = ok(&self.f.book, &["tb", "--functional", "--as-of", day]);
        functional_nets(&report)
            .into_iter()
            .filter(|(_, net)| *net != "0.00 USD")
            .map(|(account, net)| (account.to_string(), net.to_string()))
            .collect()
    }
}

/// An invoice coded to the wrong receivable, revalued at month end and then
/// moved, ends where an invoice coded correctly from the start ends: in every
/// account, at every later revaluation and in the realized result
/// (`fa-r8zg.27`).
#[test]
fn foreign_reclass_then_settlement_matches_correct_original_coding() {
    let right = ForeignInvoice::post("1210");
    let moved = ForeignInvoice::post("1200");
    right.revalue("1210", "FY2026-P03", "2026-03-31", "12");
    moved.revalue("1200", "FY2026-P03", "2026-03-31", "12");
    assert_eq!(
        moved.balances("2026-03-31"),
        BTreeMap::from([
            ("1200".into(), "110.00 USD".into()),
            ("1290".into(), "10.00 USD".into()),
            ("4000".into(), "-110.00 USD".into()),
            ("4700".into(), "-10.00 USD".into()),
        ]),
    );

    let book = &moved.f.book;
    let reclass = |extra: &[&str]| {
        let mut args = vec![
            "reclass",
            &moved.invoice,
            "--from",
            "1200",
            "--to",
            "1210",
            "--amount",
            "100.00 EUR",
            "--reason",
            "WrongAccount",
            "--effective",
            "2026-04-02",
        ];
        args.extend(extra);
        run(book, &args, None)
    };
    // The invoice's own Rate document stays with the invoice; a rate the
    // caller adds has no place in a transfer.
    let rate = moved
        .f
        .rate("typed", "spot_close", "2026-04-02", "15", "10", "HalfEven");
    let before = head(book);
    let typed = format!("{}:Rate", text(data(&rate), "oid"));
    let (status, refused) = reclass(&["--evidence", &moved.f.evidence, "--evidence", &typed]);
    assert_eq!(status, 3, "{}", refused.render());
    assert!(
        refused.render().contains("reads no exchange rate"),
        "{}",
        refused.render()
    );
    assert_eq!(head(book), before, "a refused transfer writes nothing");

    let plan = moved.f.dir.join("reclass.plan").display().to_string();
    let (status, planned) = reclass(&["--dry-run", "--plan-out", &plan]);
    assert_eq!(status, 0, "{}", planned.render());
    assert_eq!(head(book), before, "planning a transfer writes nothing");
    let committed = ok(
        book,
        &["commit", "--plan", &plan, "--grant", "read", "--yes"],
    );
    let transfer = text(data(&committed), "vid").to_string();

    // Every account now stands where correct coding would have put it: the
    // wrong receivable and its valuation account are both back at zero.
    assert_eq!(moved.balances("2026-04-02"), right.balances("2026-04-02"));
    ok(book, &["verify", "open-items"]);
    ok(book, &["verify", "fx-conversion"]);

    // The next month end revalues the moved item at its new account, and finds
    // nothing left to revalue at the old one.
    right.revalue("1210", "FY2026-P04", "2026-04-30", "13");
    let review = moved.revalue("1210", "FY2026-P04", "2026-04-30", "13");
    assert_eq!(text(data(&review), "current_carrying_net"), "120.00 USD");
    assert_eq!(text(data(&review), "target_base_net"), "130.00 USD");
    let old = moved.revalue("1200", "FY2026-P04", "2026-04-30", "13");
    assert_eq!(text(&old, "event"), "fx_revaluation_noop");
    assert_eq!(moved.balances("2026-04-30"), right.balances("2026-04-30"));

    // The transfer opened the item on the leg that posts to 1210.
    let opened = moved
        .f
        .entry(&transfer)
        .proposal
        .legs
        .iter()
        .position(|leg| leg.account_ref == fa_model::account_vid(parse_book_id(book), "1210"))
        .expect("the transfer opens the item on 1210");
    right.settle("1210", &format!("{}:0", right.invoice));
    moved.settle("1210", &format!("{transfer}:{opened}"));
    let ended = moved.balances("2026-05-05");
    assert_eq!(ended, right.balances("2026-05-05"));
    assert_eq!(ended.get("1100").map(String::as_str), Some("140.00 USD"));
    for account in ["1200", "1210", "1290", "1291", "3900"] {
        assert_eq!(ended.get(account), None, "{account} is not zero: {ended:?}");
    }
    let (status, verified) = run_many(book, &["verify", "book"], None);
    assert_eq!(status, 0, "{verified:?}");
}

/// Undoing a transfer restores the item, its valuation and its settlement
/// capacity at the account it came from (`fa-r8zg.27`).
#[test]
fn reversing_a_foreign_reclass_restores_the_source_item() {
    let invoice = ForeignInvoice::post("1200");
    invoice.revalue("1200", "FY2026-P03", "2026-03-31", "12");
    let before = invoice.balances("2026-03-31");
    let book = &invoice.f.book;
    let (status, posted) = run(
        book,
        &[
            "reclass",
            &invoice.invoice,
            "--from",
            "1200",
            "--to",
            "1210",
            "--amount",
            "33.33 EUR",
            "--reason",
            "WrongAccount",
            "--effective",
            "2026-04-02",
        ],
        None,
    );
    assert_eq!(status, 0, "{}", posted.render());
    let transfer = text(data(&posted), "vid").to_string();
    ok(
        book,
        &[
            "reverse",
            &transfer,
            "--reason",
            "WrongAccount",
            "--effective",
            "2026-04-03",
        ],
    );
    assert_eq!(invoice.balances("2026-04-03"), before);
    invoice.revalue("1200", "FY2026-P04", "2026-04-30", "13");
    invoice.settle("1200", &format!("{}:0", invoice.invoice));
    let ended = invoice.balances("2026-05-05");
    for account in ["1200", "1210", "1290", "1291", "3900"] {
        assert_eq!(ended.get(account), None, "{account} is not zero: {ended:?}");
    }
}

/// A sealed review of a transfer is posted by the command it prints, which
/// reads the item's history like the command that sealed it.
#[test]
fn a_sealed_foreign_reclass_is_posted_by_the_command_it_prints() {
    let moved = ForeignInvoice::post("1200");
    let book = &moved.f.book;
    let review = moved.f.dir.join("the move.review").display().to_string();
    let before = head(book);
    let sealed = ok(
        book,
        &[
            "reclass",
            &moved.invoice,
            "--from",
            "1200",
            "--to",
            "1210",
            "--amount",
            "100.00 EUR",
            "--reason",
            "WrongAccount",
            "--effective",
            "2026-04-02",
            "--review-out",
            &review,
        ],
    );
    assert_eq!(text(&sealed, "event"), "post_reviewed");
    assert_eq!(head(book), before, "a review writes nothing");
    let steps = sealed.get("next_actions").and_then(Json::as_arr).unwrap();
    let rest = text(&steps[0], "command")
        .strip_prefix("fa ")
        .expect("a command of fa");

    // A dry run plans it under the same rights, and its commit command
    // names them.
    let digest = text(data(&sealed), "review_digest");
    let planned = ok(
        book,
        &["post", "--review", &review, "--digest", digest, "--dry-run"],
    );
    let commit = planned.get("next_actions").and_then(Json::as_arr).unwrap();
    assert!(
        text(&commit[0], "command").contains(" --grant 'read' "),
        "{}",
        planned.render()
    );
    assert_eq!(head(book), before);

    // ubs:ignore[rust.security.shell-command] — the shell's reading of this program's own printed command is what is tested
    let done = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("\"$FA\" {rest}"))
        .env("FA", env!("CARGO_BIN_EXE_fa"))
        .env("FA_BOOK", book)
        .env_remove("FA_TOKEN")
        .output()
        .unwrap();
    let posted = String::from_utf8_lossy(&done.stdout).into_owned();
    assert_eq!(done.status.code(), Some(0), "{rest}\n{posted}");
    assert!(posted.contains(r#""event":"posted""#), "{posted}");
    assert_eq!(
        moved.balances("2026-04-02").get("1210").map(String::as_str),
        Some("110.00 USD")
    );
}

/// A new book of the companies MAIN and WEST with `accounts`, March 2026 open
/// and one supplier invoice on file: its folder, the book, the document.
fn book_of_two_companies(label: &str, accounts: &str) -> (PathBuf, PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "fa-cli-{label}-{}-{}",
        std::process::id(),
        head_nonce()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let book = dir.join("book");
    let file = |name: &str, body: &str| {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    };
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Importers",
            "--entity",
            "MAIN:Main Co",
            "--entity",
            "WEST:West Co",
        ],
    );
    ok(&book, &["chart", "import", &file("chart.json", accounts)]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let added = ok(
        &book,
        &[
            "document",
            "add",
            &file("invoice.txt", "Commercial invoice INV-7"),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let invoice = format!("D:{}", text(data(&added), "oid"));
    (dir, book, invoice)
}

/// Commit what `command` plans from `body`: the entry's identity and digest.
fn commit_planned(dir: &Path, book: &Path, command: &[&str], body: &str) -> (String, String) {
    let n = head_nonce();
    let intent = dir.join(format!("{n}.json")).display().to_string();
    let plan = dir.join(format!("{n}.plan")).display().to_string();
    std::fs::write(&intent, body).unwrap();
    let mut dry_run = command.to_vec();
    dry_run.extend(["--from-json", &intent, "--dry-run", "--plan-out", &plan]);
    ok(book, &dry_run);
    let mut commit = vec!["commit", "--plan", &plan];
    commit.extend(["--grant", "read", "--grant", "post"]);
    let committed = ok(book, &commit);
    let entry = data(&committed);
    (
        text(entry, "vid").to_string(),
        text(entry, "entry_digest").to_string(),
    )
}

/// `command` refuses to plan `body` and writes nothing.
fn refused_plan(dir: &Path, book: &Path, command: &[&str], body: &str) -> Json {
    let intent = dir.join(format!("{}.json", head_nonce()));
    std::fs::write(&intent, body).unwrap();
    let intent = intent.display().to_string();
    let before = head(book);
    let mut dry_run = command.to_vec();
    dry_run.extend(["--from-json", &intent, "--dry-run"]);
    let (exit, refused) = run(book, &dry_run, None);
    assert_ne!(exit, 0, "{}", refused.render());
    assert_eq!(head(book), before);
    refused
}

/// The one company that all `count` legs of an entry belong to.
fn company_of(book: &Path, vid: &str, count: usize) -> String {
    let entry = ok(book, &["entry", "show", vid]);
    let legs = rows(data(&entry), "legs");
    assert_eq!(legs.len(), count, "{}", entry.render());
    let mut companies = legs.iter().map(|leg| {
        let [tag] = rows(leg, "dimensions") else {
            panic!("one dimension expected: {}", leg.render());
        };
        assert_eq!(text(tag, "dimension"), "legal_entity");
        text(tag, "value")
    });
    let first = companies.next().unwrap();
    assert!(companies.all(|company| company == first));
    first.to_string()
}

fn names_the_entity_field(refused: &Json) {
    assert_eq!(text(data(refused), "refusal_id"), "FA-REF-005");
    let fix = text(data(refused), "fix");
    assert!(
        fix.contains("`entity`") && fix.contains("MAIN, WEST"),
        "{fix}"
    );
}

/// A purchase in foreign currency belongs to one company of the book: its
/// JSON names it once, for every leg of the advance and of the goods.
#[test]
fn a_foreign_purchase_in_a_book_of_several_companies_names_its_company() {
    let (dir, book, invoice) = book_of_two_companies(
        "purchase-company",
        r#"{"accounts":[
            {"code":"1010","name":"Cash EUR","type":"Asset","unit":"EUR"},
            {"code":"1350","name":"Supplier prepayments","type":"Asset","unit":"USD"},
            {"code":"1410","name":"Inventory in transit","type":"Asset","unit":"USD"},
            {"code":"2010","name":"Payables EUR","type":"Liability","unit":"EUR"},
            {"code":"2991","name":"Conversion clearing","type":"Equity","unit":"any-currency"}
        ]}"#,
    );
    let rate = |num: &str, as_of: &str| {
        let path = dir.join(format!("rate-{as_of}.json"));
        std::fs::write(
            &path,
            format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"100","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1700000000000000000,"purpose":"spot_close","source":"ecb-official"}}"#
            ),
        )
        .unwrap();
        let path = path.display().to_string();
        let added = ok(&book, &["fx", "rate", "add", "--from-json", &path]);
        format!("D:{}", text(data(&added), "oid"))
    };
    let (advance_rate, goods_rate) = (rate("110", "2026-03-05"), rate("120", "2026-03-10"));
    let purchase = ["fx", "purchase"];
    let advance = |entity: &str| {
        format!(
            r#"{{"kind":"prepayment",{entity}"date":"2026-03-05","key":"advance","description":"Advance to the supplier","evidence":["{invoice}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"4000.00 EUR","rate":"{advance_rate}"}}"#
        )
    };
    names_the_entity_field(&refused_plan(&dir, &book, &purchase, &advance("")));
    let (vid, digest) = commit_planned(&dir, &book, &purchase, &advance(r#""entity":"MAIN","#));
    let main = company_of(&book, &vid, 4);

    let goods = |entity: &str| {
        format!(
            r#"{{"kind":"recognition",{entity}"date":"2026-03-10","key":"goods","description":"The goods","evidence":["{invoice}"],"lot_account":"1410","payable_account":"2010","conversion_account":"2991","total_foreign_invoice":"10000.00 EUR","rate":"{goods_rate}","prepayment":{{"prepayment_entry":"E:{vid}","prepayment_entry_digest":"{digest}","prepayment_leg_ordinal":0,"prepayment_account":"1350","foreign_covered":"4000.00 EUR","historical_base":"4400.00 USD","prepayment_rate_oid":"{advance_rate}"}}}}"#
        )
    };
    // The advance is MAIN's, so WEST cannot use it up.
    for entity in ["", r#""entity":"WEST","#] {
        refused_plan(&dir, &book, &purchase, &goods(entity));
    }
    let (goods, _) = commit_planned(&dir, &book, &purchase, &goods(r#""entity":"MAIN","#));
    assert_eq!(company_of(&book, &goods, 5), main);
}

/// So does a lot whose purchase cost and freight are capitalized.
#[test]
fn a_landed_cost_capitalization_in_a_book_of_several_companies_names_its_company() {
    let (dir, book, invoice) = book_of_two_companies(
        "landed-company",
        r#"{"accounts":[
            {"code":"1400","name":"Inventory lots","type":"Asset","unit":"any"},
            {"code":"1410","name":"Inventory in transit","type":"Asset","unit":"USD"},
            {"code":"1490","name":"Quantity offset","type":"Equity","unit":"SHARE"},
            {"code":"2050","name":"Freight clearing","type":"Liability","unit":"USD"}
        ]}"#,
    );
    let landed = ["rule", "landed-cost"];
    let request = |key: &str, entity: &str| {
        format!(
            r#"{{
              "mode": "evaluate",
              "container": {{
                "container_id": "CONT-7",
                "effective_date": "2026-03-10",
                "lots": [{{"lot_code": "LOT-A", "quantity": 100, "weight": 600, "fob_value": "6000.00 USD"}}]
              }},
              "rule": {{
                "name": "importer_lc",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [{{
                  "name": "ocean_freight",
                  "kind": "ocean_freight",
                  "clearing_account": "2050",
                  "value_spec": {{"kind": "declared_amount"}},
                  "basis": "weight",
                  "allocation": {{"law": "LargestRemainder"}}
                }}]
              }},
              "inputs": [{{"component": "ocean_freight", "source_document": "{invoice}", "amount": "1000.00 USD"}}],
              "capitalize": {{
                "lot_code": "LOT-A",{entity}
                "inventory_account": "1400",
                "quantity_offset_account": "1490",
                "quantity": "100.000000 SHARE",
                "purchase_cost_account": "1410",
                "purchase_cost": "6000.00 USD",
                "key": "{key}",
                "description": "LOT-A arrives",
                "evidence": ["{invoice}"]
              }}
            }}"#
        )
    };
    names_the_entity_field(&refused_plan(&dir, &book, &landed, &request("nobody", "")));
    let [west, main] = ["WEST", "MAIN"].map(|company| {
        let body = request(company, &format!(r#""entity": "{company}","#));
        let (vid, _) = commit_planned(&dir, &book, &landed, &body);
        company_of(&book, &vid, 5)
    });
    assert_ne!(west, main);
}
