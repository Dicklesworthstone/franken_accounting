//! Financial statements through the real CLI: exact native-unit columns,
//! shared historical coordinates, retained replay, and selector refusals.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

#[path = "statements/cash_policy.rs"]
mod cash_policy;
#[path = "statements/custom.rs"]
mod custom;
#[path = "cli_support/signing_key.rs"]
mod signing_key;

use signing_key::signing_key;

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let dir = std::env::temp_dir().join(format!(
            "fa-statements-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create {}: {error}", dir.display()),
        }
    }
}

fn run(book: &Path, args: &[&str]) -> (i32, Vec<Json>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let text = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let registry = fa_cli::verbs::registry().expect("verb registry");
    let events = text
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("args={args:?}: schema: {error:?}\n{line}"));
            json::parse(line).expect("robot JSON")
        })
        .collect();
    (
        output.status.code().unwrap_or(-1),
        events,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn ok(book: &Path, args: &[&str]) -> Vec<Json> {
    let (exit, events, stderr) = run(book, args);
    assert_eq!(exit, 0, "args={args:?}\n{events:?}\n{stderr}");
    events
}

fn data(event: &Json) -> &Json {
    event.get("data").expect("data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{key}: {value:?}"))
}

fn array<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("{key}: {value:?}"))
}

fn line<'a>(statement: &'a Json, code: &str, unit: &str) -> &'a [Json] {
    let row = array(statement, "lines")
        .iter()
        .find(|row| text(row, "code") == code && text(row, "unit") == unit)
        .unwrap_or_else(|| panic!("missing {code}/{unit}: {statement:?}"));
    array(row, "amounts")
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = temporary();
        let book = dir.join("book");
        ok(&book, &["book", "create", "--name", "Statement fixture"]);
        let chart = dir.join("chart.json");
        std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"1100","name":"Yen cash","type":"Asset","unit":"JPY"},{"code":"4100","name":"Yen sales","type":"Revenue","unit":"JPY"},{"code":"6100","name":"Yen expense","type":"Expense","unit":"JPY"}]}"#).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        for period in ["FY2026-P02", "FY2026-P03"] {
            ok(&book, &["period", "open", period]);
        }
        let source = dir.join("source.txt");
        std::fs::write(&source, b"Statement test source: capital, sales and rent").unwrap();
        let doc = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let fixture = Self {
            dir,
            book,
            evidence: text(data(&doc[0]), "oid").into(),
        };
        for (key, day, debit, credit, amount) in [
            ("capital", "2026-02-01", "1000", "3000", "200.00 USD"),
            ("feb-sale", "2026-02-10", "1000", "4000", "100.00 USD"),
            ("feb-rent", "2026-02-11", "6000", "1000", "25.00 USD"),
            ("mar-sale", "2026-03-10", "1000", "4000", "90.00 USD"),
            ("mar-rent", "2026-03-11", "6000", "1000", "10.00 USD"),
        ] {
            fixture.post(key, day, debit, credit, amount);
        }
        fixture.post_yen("yen-sale", "2026-03-10", "1100", "4100", "111 JPY");
        fixture.post_yen("yen-expense", "2026-03-11", "6100", "1100", "22 JPY");
        fixture
    }

    fn post(&self, key: &str, day: &str, debit: &str, credit: &str, amount: &str) {
        self.post_entry(key, day, (debit, credit, amount), "");
    }

    /// An entry in yen, valued at the day's rate of one cent.
    fn post_yen(&self, key: &str, day: &str, debit: &str, credit: &str, amount: &str) {
        let quote = self.dir.join(format!("{key}-rate.json"));
        std::fs::write(&quote, format!(r#"{{"base_unit":"USD","quote_unit":"JPY","rate_num":"1","rate_den":"100","rounding":"HalfEven","as_of":"{day}","retrieved_at_ns":1773100800000000000,"purpose":"spot_close","source":"The day's published yen rate"}}"#)).unwrap();
        let retained = ok(
            &self.book,
            &["fx", "rate", "add", "--from-json", quote.to_str().unwrap()],
        );
        let rate = text(data(&retained[0]), "oid");
        let value = format!(r#","fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#);
        self.post_entry(key, day, (debit, credit, amount), &value);
    }

    fn post_entry(
        &self,
        key: &str,
        day: &str,
        (debit, credit, amount): (&str, &str, &str),
        value: &str,
    ) {
        let path = self.dir.join(format!("{key}.json"));
        std::fs::write(&path, format!(r#"{{"idempotency_key":"{key}","effective_date":"{day}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]{value}}}"#)).unwrap();
        ok(
            &self.book,
            &[
                "post",
                "--intent",
                path.to_str().unwrap(),
                "--evidence",
                &self.evidence,
            ],
        );
    }
}

/// A lot policy (SchemaChange 21) is a chart-install control that changes no
/// account membership, as an asset schedule (22) is: a statement certified
/// before it stays Current. Its status check used to refuse with "chart
/// install lacks its recorded chart body" (exit 8), because the scan's
/// allow-list stopped at kind 20.
#[test]
fn a_later_lot_policy_leaves_a_retained_statement_current() {
    let fixture = Fixture::new();
    let inventory = fixture.dir.join("inventory.json");
    std::fs::write(
        &inventory,
        r#"{"code":"1400","name":"Inventory","type":"Asset","unit":"any"}"#,
    )
    .unwrap();
    ok(
        &fixture.book,
        &[
            "chart",
            "open",
            inventory.to_str().unwrap(),
            "--opened",
            "2026-01-01",
        ],
    );
    let certified = ok(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    let certificate = certified
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    let oid = text(data(certificate), "oid").to_string();
    let status = ok(&fixture.book, &["certificate", "status", &oid]);
    assert_eq!(text(data(&status[0]), "status"), "Current");
    ok(
        &fixture.book,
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
    let status = ok(&fixture.book, &["certificate", "status", &oid]);
    assert_eq!(text(data(&status[0]), "status"), "Current");
    // A later posting still supersedes it: the scan is not blinded.
    fixture.post("late-sale", "2026-03-20", "1000", "4000", "5.00 USD");
    let status = ok(&fixture.book, &["certificate", "status", &oid]);
    assert_eq!(text(data(&status[0]), "status"), "SupersededBy");
}

/// Opening an account used to end this check with exit 8 ("current report
/// changed outside later contributing entries"), and so did closing an
/// account that a later import had added.
#[test]
fn a_statement_stays_checkable_after_accounts_are_opened_imported_and_closed() {
    let fixture = Fixture::new();
    let certify = |statement: &str| {
        let events = ok(
            &fixture.book,
            &["statement", statement, "--for", "FY2026-P03", "--certify"],
        );
        let certificate = events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap();
        text(data(certificate), "oid").to_string()
    };
    // The status, and the later entries it names.
    let status = |oid: &str| {
        let events = ok(&fixture.book, &["certificate", "status", oid]);
        let status = data(&events[0]);
        let later: Vec<String> = array(status, "later_entries")
            .iter()
            .map(|entry| entry.as_str().unwrap().to_string())
            .collect();
        (text(status, "status").to_string(), later)
    };
    let current = ("Current".to_string(), Vec::new());
    let superseded = |by: &[&String]| {
        let by: Vec<String> = by.iter().map(|entry| (*entry).clone()).collect();
        ("SupersededBy".to_string(), by)
    };
    let file = |name: &str, body: &str| {
        let path = fixture.dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_string()
    };
    // The control entry of an account opened, closed or promoted.
    let chart = |args: &[&str]| {
        let events = ok(&fixture.book, &[&["chart"], args].concat());
        let recorded = events
            .iter()
            .find(|event| text(event, "event") == "account_lifecycle")
            .unwrap();
        text(data(recorded), "control_entry").to_string()
    };
    let (income, sheet) = (certify("income-statement"), certify("balance-sheet"));
    assert_eq!(status(&income), current);
    assert_eq!(status(&sheet), current);

    let deposits = file(
        "deposits.json",
        r#"{"code":"1200","name":"Deposits","type":"Asset","unit":"USD"}"#,
    );
    let deposits = chart(&["open", &deposits, "--opened", "2026-03-01"]);
    assert_eq!(status(&income), current, "no asset is on this statement");
    assert_eq!(status(&sheet), superseded(&[&deposits]));

    let postage = file(
        "postage.json",
        r#"{"code":"6200","name":"Postage","type":"Expense","unit":"USD"}"#,
    );
    let postage = chart(&["open", &postage, "--opened", "2026-03-01"]);
    assert_eq!(status(&income), superseded(&[&postage]));
    assert_eq!(status(&sheet), superseded(&[&deposits, &postage]));

    let fees = file(
        "fees.json",
        r#"{"accounts":[{"code":"6300","name":"Fees","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&fixture.book, &["chart", "import", &fees]);
    let (name, imported) = status(&income);
    assert_eq!((name.as_str(), imported.len()), ("SupersededBy", 2));
    assert_eq!(imported[0], postage);

    // A statement prints no end date, so a closing adds nothing to the answer.
    chart(&["close", "6300", "--on", "2026-03-21"]);
    assert_eq!(status(&income), superseded(&[&postage, &imported[1]]));
    // It does print whether an account takes postings.
    let promoted = chart(&["promote", "6200", "--on", "2026-03-21"]);
    assert_eq!(
        status(&income),
        superseded(&[&postage, &imported[1], &promoted])
    );
    assert_eq!(status(&certify("income-statement")), current);
}

/// Turning an account that has postings into a summary used to refuse every
/// later statement (exit 3), and the statement of changes in equity left its
/// amounts out without a word.
#[test]
fn a_promoted_account_stays_in_every_statement_and_verifies_offline() {
    let fixture = Fixture::new();
    let path = |name: &str| fixture.dir.join(name).to_str().unwrap().to_string();
    // 6000 has rent in both months; 6300 never gets an entry.
    let postage = path("postage.json");
    std::fs::write(
        &postage,
        r#"{"code":"6300","name":"Postage","type":"Expense","unit":"USD"}"#,
    )
    .unwrap();
    ok(
        &fixture.book,
        &["chart", "open", &postage, "--opened", "2026-01-01"],
    );
    // This company layout names its expense accounts one by one.
    let mut layout = fa::CustomStatementDefinition::from_builtin(
        &fa::StatementDefinition::embedded("income-statement").unwrap(),
    );
    layout.name = "company-income".into();
    let expense = layout.lines.iter_mut().find(|line| line.code == "expense");
    let Some(fa::CustomLineSource::AccountSet { expr, .. }) = expense.map(|line| &mut line.source)
    else {
        panic!("expense mapping")
    };
    *expr = fa::AccountSetExpr::AccountCodes(["6000", "6100", "6300"].map(String::from).into());
    let layout_file = path("company-income.toml");
    std::fs::write(&layout_file, layout.to_toml().unwrap()).unwrap();
    let (plan, a, b) = custom::approved_review(
        &fixture,
        Path::new(&layout_file),
        "2026-01-01",
        "company-income",
    );
    custom::activate(&fixture, &plan, &a, &b);

    let oid = |events: &[Json]| text(custom::event(events, "report_certificate"), "oid").to_owned();
    let statements = || {
        [
            &["statement", "income-statement"][..],
            &["statement", "balance-sheet"],
            &["statement", "custom", "--definition", "company-income"],
        ]
        .map(|statement| {
            let columns = ["--for", "FY2026-P03", "--compare", "FY2026-P02"];
            let events = ok(
                &fixture.book,
                &[statement, &columns, &["--certify"]].concat(),
            );
            (custom::event(&events, "statement").clone(), oid(&events))
        })
    };
    let equity = || {
        let events = ok(
            &fixture.book,
            &[
                "statement",
                "equity-roll-forward",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
        );
        let report = custom::event(&events, "equity_roll_forward");
        (array(report, "units").to_vec(), oid(&events))
    };
    let status = |oid: &str| {
        let events = ok(&fixture.book, &["certificate", "status", oid]);
        let status = data(&events[0]);
        (
            text(status, "status").to_string(),
            array(status, "later_entries").to_vec(),
        )
    };
    let (before, (equity_before, _)) = (statements(), equity());
    let promoted = ["6000", "6300"].map(|code| {
        let events = ok(
            &fixture.book,
            &["chart", "promote", code, "--on", "2026-03-20"],
        );
        custom::event(&events, "account_lifecycle")
            .get("control_entry")
            .unwrap()
            .clone()
    });
    for (_, oid) in &before {
        assert_eq!(
            status(oid),
            ("SupersededBy".to_string(), promoted.to_vec()),
            "the statement prints whether an account takes postings"
        );
    }

    // Every amount stays. The account without one leaves the built-in
    // statements like any summary; the layout that names it keeps it.
    let (after, (equity_after, equity_oid)) = (statements(), equity());
    for ((old, _), (new, _)) in before.iter().zip(&after) {
        assert_eq!(array(new, "lines"), array(old, "lines"));
    }
    assert_eq!(
        line(&after[0].0, "expense", "USD"),
        &[Json::Str("10.00 USD".into()), Json::Str("25.00 USD".into())]
    );
    let printed = |statement: &Json, code: &str| {
        array(statement, "mappings")
            .iter()
            .any(|mapping| text(mapping, "account") == code)
    };
    assert_eq!(
        after
            .each_ref()
            .map(|(statement, _)| (printed(statement, "6000"), printed(statement, "6300"))),
        [(true, false), (true, false), (true, true)]
    );
    assert_eq!(equity_after, equity_before);
    assert_eq!(text(&equity_after[0], "net_income"), "80.00 USD");
    let lint = ok(
        &fixture.book,
        &["statement", "lint", "--file", &layout_file],
    );
    assert_eq!(
        custom::event(&lint, "statement_lint").get("clean"),
        Some(&Json::Bool(true))
    );
    let ledger = ok(
        &fixture.book,
        &[
            "gl",
            "--account",
            "6000",
            "--from",
            "2026-02-01",
            "--to",
            "2026-03-31",
        ],
    );
    let cells = array(custom::event(&ledger, "general_ledger"), "cells");
    assert_eq!(text(&cells[0], "closing"), "35.00 USD");

    // It still takes no new posting.
    let rent = path("more-rent.json");
    std::fs::write(&rent, r#"{"idempotency_key":"more-rent","effective_date":"2026-03-12","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#).unwrap();
    let (exit, refused, _) = run(
        &fixture.book,
        &["post", "--intent", &rent, "--evidence", &fixture.evidence],
    );
    assert_eq!(exit, 3, "{refused:?}");
    assert_eq!(text(data(&refused[0]), "refusal_id"), "FA-REF-002");

    // A recipient without the book reaches the same amounts.
    ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    for (index, oid) in after
        .iter()
        .map(|(_, oid)| oid)
        .chain([&equity_oid])
        .enumerate()
    {
        let bundle = path(&format!("report-{index}.fab"));
        let receipt = path(&format!("report-{index}.receipt"));
        let produced = ok(
            &fixture.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &format!("C:{oid}"),
                "--out",
                &bundle,
                "--receipt-out",
                &receipt,
            ],
        );
        let produced = custom::event(&produced, "bundle_produced");
        let mut argv = [
            "report",
            &bundle,
            "--key",
            text(produced, "checkpoint_public_key"),
            "--receipt",
            &receipt,
            "--json",
        ]
        .map(str::to_string)
        .to_vec();
        // The digest, and for some reports the units to confirm.
        if let Some((_, expected)) = text(produced, "verify").split_once("--expect ") {
            argv.push("--expect".to_string());
            argv.extend(expected.split_whitespace().map(str::to_string));
        }
        let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
        assert_eq!(
            offline.exit, 0,
            "report {index}: {}{}",
            offline.stdout, offline.stderr
        );
    }
    for (_, oid) in &after {
        assert_eq!(status(oid), ("Current".to_string(), Vec::new()));
    }
}

/// `sweep now` writes entries nobody typed: it reverses an accrual when its
/// day has come and releases a hold that ran out. A recipient without the book
/// still verifies the next statement in the book's currency.
#[test]
fn dollar_statements_verify_offline_after_the_ledger_wrote_entries_by_itself() {
    let dir = temporary();
    let book = dir.join("book");
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let file = |name: &str, content: &str| {
        std::fs::write(dir.join(name), content).unwrap();
        path(name)
    };
    let create = ["book", "create", "--name", "Swept", "--time-zone", "UTC"];
    ok(&book, &create);
    let chart = file(
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    for period in ["FY2026-P01", "FY2026-P02"] {
        ok(&book, &["period", "open", period]);
    }
    let memo = file("memo.txt", "capital, accrued rent and a deposit");
    let memo = ok(
        &book,
        &[
            "document",
            "add",
            &memo,
            "--kind",
            "Memo",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&memo[0]), "oid").to_owned();
    let entry = |key: &str, day: &str, debit: &str, credit: &str, amount: &str| {
        file(
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{day}","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]}}"#
            ),
        )
    };
    let swept = |field: &str| {
        let events = ok(&book, &["sweep", "now"]);
        data(&events[0]).get(field).cloned()
    };
    let capital = entry("capital", "2026-01-05", "1000", "3000", "200.00 USD");
    ok(&book, &["post", "--intent", &capital]);
    let accrual = entry("accrual", "2026-01-31", "6000", "1000", "40.00 USD");
    let reverse_on = ["accrue", "--reverse-on", "2026-02-01", "--intent", &accrual];
    ok(&book, &reverse_on);
    assert_eq!(swept("reversals_minted"), Some(Json::Int(1)));
    let deposit = entry("deposit", "2026-02-03", "6000", "1000", "7.00 USD");
    ok(
        &book,
        &["reserve", "--timeout-ns", "1", "--intent", &deposit],
    );
    assert_eq!(swept("expired"), Some(Json::Int(1)));

    let events = ok(
        &book,
        &[
            "statement",
            "balance-sheet",
            "--functional",
            "--for",
            "FY2026-P02",
            "--certify",
        ],
    );
    let assets = line(custom::event(&events, "statement"), "assets", "USD");
    assert_eq!(assets, &[Json::Str("200.00 USD".into())]);
    let certificate = text(custom::event(&events, "report_certificate"), "oid");
    ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let (bundle, receipt) = (path("report.fab"), path("report.receipt"));
    let produced = ok(
        &book,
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
    let key = text(
        custom::event(&produced, "bundle_produced"),
        "checkpoint_public_key",
    );
    let argv = [
        "report",
        &bundle,
        "--key",
        key,
        "--receipt",
        &receipt,
        "--json",
    ]
    .map(str::to_string);
    let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
    assert_eq!(offline.exit, 0, "{}{}", offline.stdout, offline.stderr);
}

#[test]
fn equity_roll_forward_shows_prior_period_adjustments_and_ties() {
    let dir = temporary();
    let book = dir.join("book");
    let invoke_result = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .output()
            .expect("run the cross-year PPA workflow");
        let exit = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!(
            "PPA argv=fa --book {book:?} {args:?} --json exit={exit}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let registry = fa_cli::verbs::registry().unwrap();
        let events = stdout
            .lines()
            .map(|line| {
                registry.check_line(line).unwrap();
                json::parse(line).unwrap()
            })
            .collect::<Vec<_>>();
        (exit, events)
    };
    let invoke = |args: &[&str]| {
        let (exit, events) = invoke_result(args);
        assert_eq!(exit, 0, "cross-year PPA step: {args:?}");
        events
    };
    invoke(&["book", "create", "--name", "Cross-year PPA"]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    )
    .unwrap();
    invoke(&["chart", "import", chart.to_str().unwrap()]);
    invoke(&["chart", "role", "3000", "retained_earnings"]);
    for year in ["2025", "2026"] {
        invoke(&["period", "create", "--fiscal-year", year]);
    }
    for period in ["FY2025-P12", "FY2026-P01"] {
        invoke(&["period", "open", period]);
    }
    let source = dir.join("source.txt");
    std::fs::write(
        &source,
        b"Fixture bank advice: an omitted December 2025 receipt.",
    )
    .unwrap();
    let document = invoke(&[
        "document",
        "add",
        source.to_str().unwrap(),
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&document[0]), "oid");
    let opening = dir.join("opening.json");
    std::fs::write(&opening, r#"{"idempotency_key":"2025-capital","effective_date":"2025-12-01","legs":[{"side":"debit","account":"1000","amount":"100.00 USD"},{"side":"credit","account":"3000","amount":"100.00 USD"}]}"#).unwrap();
    invoke(&[
        "post",
        "--intent",
        opening.to_str().unwrap(),
        "--evidence",
        evidence,
    ]);
    invoke(&["period", "soft-close", "FY2025-P12"]);
    invoke(&[
        "period",
        "close",
        "FY2025-P12",
        "--reason",
        "Scheduled",
        "--yes",
    ]);

    // A Close admits audit adjustments; it is never an issuance anchor.
    let (exit, not_reported) = invoke_result(&[
        "statement",
        "equity-roll-forward",
        "--for",
        "FY2025-P12",
        "--as-originally-reported",
    ]);
    assert_eq!(exit, 3, "{not_reported:?}");
    assert_eq!(text(data(&not_reported[0]), "refusal_id"), "FA-REF-161");

    let equity_args = [
        "statement",
        "equity-roll-forward",
        "--from",
        "2026-01-01",
        "--to",
        "2026-12-31",
        "--unit",
        "USD",
        "--label",
        "FY2026 correction",
    ];
    let before_path = dir.join("before.cert");
    let mut before_args = equity_args.to_vec();
    before_args.extend(["--certificate-out", before_path.to_str().unwrap()]);
    let before = invoke(&before_args);
    let original = data(&before[0]).clone();
    let original_unit = &array(&original, "units")[0];
    assert_eq!(text(original_unit, "opening_total_equity"), "100.00 USD");
    assert_eq!(text(original_unit, "prior_period_adjustments"), "0.00 USD");
    let original_prefix = original.get("known_at").unwrap().render();

    // Record the real January statement that left the entity before the
    // correction. Its certified prefix, not its later publication, pins the
    // original equity view. The period remains open for the lawful PPA.
    let issued = invoke(&[
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P01",
        "--certify",
    ]);
    let issued_prefix = data(&issued[0]).get("known_at").unwrap().clone();
    let issued_certificate = issued
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    let issue = invoke(&[
        "statement",
        "issue",
        "--certificate",
        text(data(issued_certificate), "oid"),
        "--issued-to",
        "board",
        "--dry-run",
    ]);
    let issue_plan = dir.join("issue.plan");
    std::fs::write(&issue_plan, text(data(&issue[0]), "bytes")).unwrap();
    let issue_approval = invoke(&[
        "approve",
        "--proposal",
        text(data(&issue[0]), "proposal_digest"),
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
    ]);
    invoke(&[
        "statement",
        "issue",
        "--plan",
        issue_plan.to_str().unwrap(),
        "--approval",
        text(data(&issue_approval[0]), "approval_vid"),
    ]);

    invoke(&[
        "case",
        "open",
        "--kind",
        "PriorPeriodAdjustment",
        "--periods",
        "FY2025-P12",
        "--determined-on",
        "2026-01-02",
        "--authority",
        evidence,
    ]);
    invoke(&["scenario", "fork", "adjusted", "--as", "analyst"]);
    let intent = dir.join("adjustment.json");
    std::fs::write(&intent, format!(r#"{{"idempotency_key":"cross-year-ppa","effective_date":"2026-01-02","relates_to":"FY2025-P12","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"50.00 USD"}},{{"side":"credit","account":"3000","amount":"50.00 USD"}}]}}"#)).unwrap();
    invoke(&[
        "scenario",
        "run",
        "adjusted",
        "--intent",
        intent.to_str().unwrap(),
        "--as",
        "analyst",
    ]);
    let diff = dir.join("adjusted.diff");
    invoke(&[
        "scenario",
        "diff",
        "adjusted",
        "--period",
        "FY2025-P12",
        "--period",
        "FY2026-P01",
        "--certificate-out",
        diff.to_str().unwrap(),
    ]);
    invoke(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        diff.to_str().unwrap(),
    ]);
    let plan = invoke(&["case", "approve", "1", "--dry-run"]);
    let digest = text(data(&plan[0]), "digest");
    let mut approvals = Vec::new();
    for principal in ["controller", "auditor"] {
        let approved = invoke(&[
            "approve",
            "--proposal",
            digest,
            "--as",
            principal,
            "--sign-key",
            &signing_key(&book, principal),
        ]);
        approvals.push(text(data(&approved[0]), "approval_vid").to_string());
    }
    invoke(&[
        "case",
        "approve",
        "1",
        "--approval",
        &approvals[0],
        "--approval",
        &approvals[1],
    ]);
    let posted = invoke(&["case", "post", "1", "--yes"]);
    assert_eq!(
        data(&posted[0]).get("already_recorded"),
        Some(&Json::Bool(false))
    );
    let retry = invoke(&["case", "post", "1", "--yes"]);
    assert_eq!(
        data(&retry[0]).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    let posted_members = array(data(&posted[0]).get("case").unwrap(), "posted");
    assert_eq!(posted_members.len(), 1);
    assert_eq!(
        posted_members,
        array(data(&retry[0]).get("case").unwrap(), "posted"),
        "an exact retry returns the same plans, entries and entry digests"
    );

    let after_path = dir.join("after.cert");
    let mut after_args = equity_args.to_vec();
    after_args.extend([
        "--as-currently-stated",
        "--certificate-out",
        after_path.to_str().unwrap(),
    ]);
    let after = invoke(&after_args);
    let current = data(&after[0]);
    let unit = &array(current, "units")[0];
    for (field, amount) in [
        ("opening_total_equity", "100.00 USD"),
        ("prior_period_adjustments", "50.00 USD"),
        ("opening_equity_as_adjusted", "150.00 USD"),
        ("closing_total_equity", "150.00 USD"),
        ("net_income", "0.00 USD"),
        ("other_equity_movements", "0.00 USD"),
        ("tie_out_residual", "0.00 USD"),
    ] {
        assert_eq!(text(unit, field), amount, "{current:?}");
    }
    let movements = array(current, "movements");
    assert_eq!(movements.len(), 1);
    assert_eq!(text(&movements[0], "kind"), "prior_period_adjustment");
    assert_eq!(text(&movements[0], "relates_to"), "FY2025-P12");
    assert_eq!(text(&movements[0], "effective_date"), "2026-01-02");
    assert_eq!(text(&movements[0], "account"), "3000");
    assert_eq!(movements[0].get("case"), Some(&Json::Int(1)));
    let balance = invoke(&["statement", "balance-sheet", "--for", "FY2026-P12"]);
    assert_eq!(
        line(data(&balance[0]), "total_equity", "USD"),
        &[Json::Str("150.00 USD".into())]
    );

    let period_args = [
        "statement",
        "equity-roll-forward",
        "--for",
        "FY2026-P01",
        "--unit",
        "USD",
        "--label",
        "FY2026 correction",
    ];
    let originally_path = dir.join("originally-reported.cert");
    let mut originally_args = period_args.to_vec();
    originally_args.extend([
        "--as-originally-reported",
        "--certificate-out",
        originally_path.to_str().unwrap(),
    ]);
    let originally = invoke(&originally_args);
    let original_january = data(&originally[0]);
    assert_eq!(original_january.get("known_at"), Some(&issued_prefix));
    assert_eq!(text(original_january, "effective_from"), "2026-01-01");
    assert_eq!(text(original_january, "effective_through"), "2026-01-31");
    assert!(array(original_january, "movements").is_empty());
    let original_january_unit = &array(original_january, "units")[0];
    for (field, amount) in [
        ("opening_total_equity", "100.00 USD"),
        ("prior_period_adjustments", "0.00 USD"),
        ("opening_equity_as_adjusted", "100.00 USD"),
        ("closing_total_equity", "100.00 USD"),
        ("net_income", "0.00 USD"),
        ("tie_out_residual", "0.00 USD"),
    ] {
        assert_eq!(
            text(original_january_unit, field),
            amount,
            "{original_january:?}"
        );
    }
    let issued_prefix_text = issued_prefix.render();
    let mut at_issue_args = period_args.to_vec();
    at_issue_args.extend(["--known-at", &issued_prefix_text]);
    assert_eq!(data(&invoke(&at_issue_args)[0]), original_january);

    let mut current_period_args = period_args.to_vec();
    current_period_args.push("--as-currently-stated");
    let current_period = invoke(&current_period_args);
    let current_january = data(&current_period[0]);
    assert_eq!(text(current_january, "effective_through"), "2026-01-31");
    assert_eq!(array(current_january, "units"), array(current, "units"));
    assert_eq!(array(current_january, "movements"), movements);
    let expected = format!(
        r#"{{"kind":"equity-roll-forward","units":["USD"],"label":"FY2026 correction","from":"2026-01-01","through":"2026-01-31","known_at":{issued_prefix_text},"issuance_accounts":[],"distribution_accounts":[]}}"#
    );
    let replayed_original = invoke(&[
        "replay",
        originally_path.to_str().unwrap(),
        "--expect",
        &expected,
    ]);
    let replayed_original = replayed_original
        .iter()
        .find(|event| text(event, "event") == "equity_roll_forward")
        .unwrap();
    assert_eq!(data(replayed_original), original_january);

    for (path, report, prefix) in [
        (&before_path, &original, original_prefix),
        (
            &after_path,
            current,
            current.get("known_at").unwrap().render(),
        ),
    ] {
        let expected = format!(
            r#"{{"kind":"equity-roll-forward","units":["USD"],"label":"FY2026 correction","from":"2026-01-01","through":"2026-12-31","known_at":{prefix},"issuance_accounts":[],"distribution_accounts":[]}}"#
        );
        let replayed = invoke(&["replay", path.to_str().unwrap(), "--expect", &expected]);
        let replayed = replayed
            .iter()
            .find(|event| text(event, "event") == "equity_roll_forward")
            .unwrap();
        assert_eq!(
            data(replayed),
            report,
            "historical and adjusted certificates retain their own prefix"
        );
    }
}

#[test]
fn equity_current_view_rejects_historical_selectors_before_opening_a_book() {
    let dir = temporary();
    let book = dir.join("absent-book");
    for flag in ["--known-at", "--as-known-at"] {
        for value in ["HEAD", "0", "not-an-instant"] {
            let args = [
                "statement",
                "equity-roll-forward",
                "--from",
                "2026-01-01",
                "--to",
                "2026-12-31",
                "--unit",
                "USD",
                "--as-currently-stated",
                flag,
                value,
            ];
            let output = Command::new(env!("CARGO_BIN_EXE_fa"))
                .arg("--book")
                .arg(&book)
                .args(args)
                .arg("--json")
                .env_remove("FA_BOOK")
                .output()
                .expect("run the conflicting equity selectors");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            eprintln!(
                "equity view argv=fa --book {book:?} {args:?} --json exit={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status.code()
            );
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            let registry = fa_cli::verbs::registry().unwrap();
            let events: Vec<Json> = stdout
                .lines()
                .map(|line| {
                    registry.check_line(line).unwrap();
                    json::parse(line).unwrap()
                })
                .collect();
            assert_eq!(events.len(), 1, "{events:?}");
            assert_eq!(text(&events[0], "event"), "error");
            assert!(stdout.contains("--as-currently-stated"), "{stdout}");
            assert!(stdout.contains("cannot be combined"), "{stdout}");
            assert!(stdout.contains(flag), "{stdout}");
            assert!(
                !book.exists(),
                "a conflicting selector must not open a book"
            );
        }
    }
}

#[test]
fn equity_period_views_require_an_unambiguous_selector_before_opening_a_book() {
    let dir = temporary();
    let book = dir.join("absent-period-book");
    for selectors in [
        vec!["--for", ""],
        vec!["--for", "FY2026-P01", "--for", "FY2026-P02"],
        vec!["--for", "FY2026-P01", "--from", "2026-01-01"],
        vec!["--for", "FY2026-P01", "--to", "2026-01-31"],
        vec![
            "--from",
            "2026-01-01",
            "--to",
            "2026-12-31",
            "--as-originally-reported",
        ],
    ] {
        let mut args = vec!["statement", "equity-roll-forward"];
        args.extend(selectors);
        let (exit, events, stderr) = run(&book, &args);
        eprintln!(
            "equity period argv=fa --book {book:?} {args:?} --json exit={exit}\nevents={events:?}\nstderr:\n{stderr}"
        );
        assert_eq!(exit, 2, "{args:?}\n{events:?}\n{stderr}");
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(text(&events[0], "event"), "error");
        assert!(!book.exists(), "ambiguous selectors must not open a book");
    }
}

#[test]
fn statements_carry_opening_history_and_separate_exact_comparative_units() {
    let fixture = Fixture::new();
    let bs = ok(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
        ],
    );
    assert_eq!(text(&bs[0], "event"), "statement");
    let report = data(&bs[0]);
    assert_eq!(
        line(report, "assets", "USD"),
        &[
            Json::Str("355.00 USD".into()),
            Json::Str("275.00 USD".into())
        ]
    );
    assert_eq!(
        line(report, "balance_check", "USD"),
        &[Json::Str("0.00 USD".into()), Json::Str("0.00 USD".into())]
    );
    assert_eq!(
        line(report, "assets", "JPY"),
        &[Json::Str("89 JPY".into()), Json::Str("0 JPY".into())]
    );
    assert_eq!(array(report, "columns").len(), 2);
    assert_eq!(text(&array(report, "columns")[0], "mode"), "stock");
    assert_eq!(array(report, "mappings").len(), 7);

    let income = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
        ],
    );
    let report = data(&income[0]);
    assert_eq!(
        line(report, "net_income", "USD"),
        &[Json::Str("80.00 USD".into()), Json::Str("75.00 USD".into())]
    );
    assert_eq!(
        line(report, "net_income", "JPY"),
        &[Json::Str("89 JPY".into()), Json::Str("0 JPY".into())]
    );
    assert_eq!(text(&array(report, "columns")[0], "mode"), "activity");
    assert_eq!(array(report, "mappings").len(), 4);
    assert_eq!(bs[0].get("certificate"), Some(&Json::Null));
    assert_eq!(income[0].get("certificate"), Some(&Json::Null));
}

#[test]
fn retained_statement_replay_preserves_both_columns_after_later_postings() {
    let fixture = Fixture::new();
    let original = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--certify",
        ],
    );
    assert_eq!(original.len(), 2);
    assert_eq!(text(&original[1], "event"), "report_certificate");
    let oid = text(data(&original[1]), "oid");
    let replay = ok(&fixture.book, &["replay", &format!("C:{oid}")]);
    assert_eq!(
        original[0], replay[0],
        "same original and replay robot envelope"
    );
    fixture.post("later-sale", "2026-03-20", "1000", "4000", "20.00 USD");
    assert_eq!(
        ok(&fixture.book, &["replay", &format!("C:{oid}")])[0],
        original[0]
    );
    let now = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
        ],
    );
    assert_eq!(
        line(data(&now[0]), "net_income", "USD"),
        &[
            Json::Str("100.00 USD".into()),
            Json::Str("75.00 USD".into())
        ]
    );
    let known_at = data(&original[0]).get("known_at").unwrap().render();
    let historical = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--known-at",
            &known_at,
        ],
    );
    assert_eq!(data(&historical[0]), data(&original[0]));
    let alias = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--as-known-at",
            &known_at,
        ],
    );
    assert_eq!(historical, alias);
}

#[test]
fn statement_selectors_are_explicit_and_output_files_are_never_replaced() {
    let fixture = Fixture::new();
    for args in [
        vec!["statement", "balance-sheet"],
        vec!["statement", "cash-flow", "--for", "FY2026-P03"],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--for",
            "FY2026-P02",
        ],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--known-at",
            "HEAD",
            "--as-known-at",
            "HEAD",
        ],
        vec![
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--known-at",
            "18446744073709551616",
        ],
    ] {
        let (exit, events, _) = run(&fixture.book, &args);
        assert_eq!(exit, 2, "{args:?}: {events:?}");
        assert_eq!(events.len(), 1);
        assert_eq!(text(&events[0], "event"), "error");
    }
    let path = fixture.dir.join("statement.cert");
    let args = [
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--certificate-out",
        path.to_str().unwrap(),
    ];
    let certified = ok(&fixture.book, &args);
    assert_eq!(certified.len(), 2);
    let bytes = std::fs::read(&path).unwrap();
    let (exit, events, _) = run(&fixture.book, &args);
    assert_ne!(exit, 0);
    assert!(events.iter().all(|event| text(event, "event") == "error"));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        ok(&fixture.book, &["replay", path.to_str().unwrap()])[0],
        certified[0]
    );
}

#[test]
fn certified_comparisons_and_traces_retain_the_complete_family_across_processes() {
    let fixture = Fixture::new();
    let snapshot = ok(
        &fixture.book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    );
    let before = data(&snapshot[0]).get("known_at").unwrap().render();
    fixture.post("bridge-sale", "2026-03-14", "1000", "4000", "17.00 USD");
    let snapshot = ok(
        &fixture.book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    );
    let after = data(&snapshot[0]).get("known_at").unwrap().render();
    let mut originals = Vec::new();
    for mode in ["diff", "trace"] {
        let path = fixture.dir.join(format!("{mode}.cert"));
        let args = [
            "statement",
            mode,
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            &before,
            "--after",
            &after,
            "--certify",
            "--certificate-out",
            path.to_str().unwrap(),
        ];
        let original = ok(&fixture.book, &args);
        assert_eq!(original.len(), 2, "{mode}: {original:?}");
        assert_eq!(text(&original[0], "event"), format!("statement_{mode}"));
        assert_eq!(text(&original[1], "event"), "report_certificate");
        let oid = text(data(&original[1]), "oid").to_string();
        assert_eq!(text(&original[0], "certificate"), oid);
        let bytes = std::fs::read(&path).unwrap();
        let artifact = fa::ReportArtifact::decode(&bytes).unwrap();
        assert_eq!(artifact.family().name(), format!("statement-{mode}"));
        assert_eq!(artifact.known_at().0.to_string(), after);
        let handle = format!("C:{oid}");
        assert_eq!(
            ok(&fixture.book, &["replay", &handle]),
            vec![original[0].clone()],
        );
        assert_eq!(
            ok(&fixture.book, &["replay", path.to_str().unwrap()]),
            vec![original[0].clone()],
        );
        let output_path = fixture.dir.join(format!("{mode}.report"));
        let replay = ok(
            &fixture.book,
            &["replay", &handle, "--output", output_path.to_str().unwrap()],
        );
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0], original[0]);
        assert_eq!(text(&replay[1], "event"), "report_replayed");
        assert_eq!(text(data(&replay[1]), "family"), artifact.family().name());
        assert_eq!(std::fs::read(&output_path).unwrap(), artifact.output());
        assert_eq!(
            data(&replay[1]).get("output_bytes"),
            Some(&Json::Int(artifact.output().len() as i128)),
        );
        assert_eq!(
            data(&replay[1]).get("output_digest"),
            data(&original[1]).get("output_digest"),
        );
        // Fixed endpoints produce the same certificate after retention
        // advances the metadata frontier. Exact retry publishes nothing.
        let retry = ok(
            &fixture.book,
            &[
                "statement",
                mode,
                "--definition",
                "income-statement",
                "--for",
                "FY2026-P03",
                "--before",
                &before,
                "--after",
                &after,
                "--certify",
            ],
        );
        assert_eq!(text(data(&retry[1]), "oid"), oid);
        assert_eq!(
            data(&retry[1]).get("recorded_at"),
            data(&original[1]).get("recorded_at"),
        );
        let status = ok(&fixture.book, &["certificate", "status", &handle]);
        assert_eq!(text(data(&status[0]), "status"), "Current");
        assert_eq!(text(data(&status[0]), "oid"), oid);
        assert_eq!(data(&status[0]).get("known_at").unwrap().render(), after);

        // Forge the derived output and recompute its unsigned content hash.
        // The container still decodes, so refusal must come from full source
        // replay and reconstruction of the bridge or publication attribution.
        let mut forged = bytes.clone();
        let body_end = forged.len() - 32;
        forged[body_end - 1] ^= 1;
        let domain: &[u8] = if mode == "diff" {
            b"fa:statement-diff-certificate-digest:v1"
        } else {
            b"fa:statement-trace-certificate-digest:v1"
        };
        let digest = fa_model::domain_digest(domain, &[&forged[..body_end]]);
        forged[body_end..].copy_from_slice(&digest);
        fa::ReportArtifact::decode(&forged)
            .expect("an intact unsigned container is not a replay proof");
        let forged_path = fixture.dir.join(format!("{mode}-forged.cert"));
        std::fs::write(&forged_path, forged).unwrap();
        let refused_output = fixture.dir.join(format!("{mode}-must-not-exist.report"));
        for command in [
            vec![
                "replay",
                forged_path.to_str().unwrap(),
                "--output",
                refused_output.to_str().unwrap(),
            ],
            vec!["certificate", "status", forged_path.to_str().unwrap()],
        ] {
            let (exit, events, _) = run(&fixture.book, &command);
            assert_eq!(exit, 8, "{command:?}: {events:?}");
            assert_eq!(events.len(), 1);
            assert_eq!(text(&events[0], "event"), "error");
            assert!(!refused_output.exists());
        }
        let (exit, events, _) = run(
            &fixture.book,
            &["replay", &handle, "--output", output_path.to_str().unwrap()],
        );
        assert_eq!(exit, 2);
        assert_eq!(events.len(), 1);
        assert_eq!(text(&events[0], "event"), "error");
        assert_eq!(std::fs::read(output_path).unwrap(), artifact.output());
        originals.push((handle, original[0].clone()));
    }
    // A late February entry does not affect this March activity selector.
    // A backdated March entry does, without changing the historical bytes.
    fixture.post(
        "unrelated-late-sale",
        "2026-02-14",
        "1000",
        "4000",
        "23.00 USD",
    );
    for (handle, _) in &originals {
        let status = ok(&fixture.book, &["certificate", "status", handle]);
        assert_eq!(text(data(&status[0]), "status"), "Current");
    }
    fixture.post("backdated-sale", "2026-03-12", "1000", "4000", "29.00 USD");
    for (handle, original) in &originals {
        let status = ok(&fixture.book, &["certificate", "status", handle]);
        assert_eq!(text(data(&status[0]), "status"), "SupersededBy");
        assert!(!array(data(&status[0]), "later_entries").is_empty());
        assert_eq!(
            ok(&fixture.book, &["replay", handle]),
            vec![original.clone()],
        );
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn retained_statement_certificates_bridge_and_trace_without_reselecting_head() {
    let fixture = Fixture::new();
    let income = ["statement", "income-statement", "--for", "FY2026-P03"];
    let head = || {
        data(&ok(&fixture.book, &income)[0])
            .get("known_at")
            .unwrap()
            .render()
    };
    let first = ok(&fixture.book, &[&income[..], &["--certify"][..]].concat());
    let before_oid = text(data(&first[1]), "oid").to_string();
    let before = data(&first[0]).get("known_at").unwrap().render();
    fixture.post("bridge-sale", "2026-03-14", "1000", "4000", "17.00 USD");
    let after_path = fixture.dir.join("after.cert");
    let second = ok(
        &fixture.book,
        &[
            &income[..],
            &[
                "--certify",
                "--certificate-out",
                after_path.to_str().unwrap(),
            ][..],
        ]
        .concat(),
    );
    let after_oid = text(data(&second[1]), "oid").to_string();
    let after = data(&second[0]).get("known_at").unwrap().render();
    let balance = ok(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    let balance_oid = format!("C:{}", text(data(&balance[1]), "oid"));
    // The certificates fix the frontiers, so a later HEAD cannot leak in.
    fixture.post("later-sale", "2026-03-20", "1000", "4000", "20.00 USD");
    let (b, a) = (format!("C:{before_oid}"), format!("C:{after_oid}"));
    let sequence = |mode: &str| {
        ok(
            &fixture.book,
            &[
                "statement",
                mode,
                "--definition",
                "income-statement",
                "--for",
                "FY2026-P03",
                "--before",
                &before,
                "--after",
                &after,
            ],
        )
    };
    let by_sequence = sequence("diff");
    let at = head();
    let bridged = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &b,
            "--after-certificate",
            &a,
        ],
    );
    assert_eq!(bridged, by_sequence);
    assert_eq!(bridged[0].get("certificate"), Some(&Json::Null));
    assert_eq!(
        data(&bridged[0]).get("after_known_at").unwrap().render(),
        after
    );
    // A bare digest and the saved file name the same certificates.
    assert_eq!(
        ok(
            &fixture.book,
            &[
                "statement",
                "diff",
                "--before-certificate",
                &before_oid,
                "--after-certificate",
                after_path.to_str().unwrap(),
            ],
        ),
        by_sequence
    );
    // Stating the statement one means is checked against the certificates.
    assert_eq!(
        ok(
            &fixture.book,
            &[
                "statement",
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--for",
                "FY2026-P03",
                "--definition",
                "income-statement",
            ],
        ),
        by_sequence
    );
    assert_eq!(head(), at, "an uncertified bridge writes nothing");

    let certified = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &b,
            "--after-certificate",
            &a,
            "--certify",
        ],
    );
    assert_eq!(certified.len(), 2);
    assert_eq!(data(&certified[0]), data(&by_sequence[0]));
    let diff_oid = text(data(&certified[1]), "oid").to_string();
    assert_eq!(text(&certified[0], "certificate"), diff_oid);
    let comparison =
        fa::StatementDiffCertificate::decode(&unhex(text(data(&certified[1]), "bytes"))).unwrap();
    let (old, new) = comparison.sources();
    assert_eq!(hex(&old.digest), before_oid);
    assert_eq!(hex(&new.digest), after_oid);
    assert_eq!(
        new.canonical_bytes().unwrap(),
        std::fs::read(&after_path).unwrap(),
        "the comparison keeps the exact retained source, not a re-certification"
    );
    let diff_handle = format!("C:{diff_oid}");
    assert_eq!(
        ok(&fixture.book, &["replay", &diff_handle]),
        vec![certified[0].clone()]
    );

    let trace = ok(
        &fixture.book,
        &[
            "statement",
            "trace",
            "--from-diff",
            &diff_handle,
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    assert_eq!(trace.len(), 2);
    assert_eq!(text(&trace[0], "event"), "statement_trace");
    assert_eq!(data(&trace[0]), data(&sequence("trace")[0]));
    let attributed =
        fa::StatementTraceCertificate::decode(&unhex(text(data(&trace[1]), "bytes"))).unwrap();
    let sources = attributed.sources();
    assert_eq!(hex(&sources.first().unwrap().digest), before_oid);
    assert_eq!(hex(&sources.last().unwrap().digest), after_oid);
    let trace_handle = format!("C:{}", text(data(&trace[1]), "oid"));
    assert_eq!(
        ok(&fixture.book, &["replay", &trace_handle]),
        vec![trace[0].clone()]
    );

    // The comparison and its trace export the library's own workpapers, to a
    // new file or inline, and exporting is a read.
    let at = head();
    let diff_path = fixture.dir.join("bridge.jsonl");
    let trace_path = fixture.dir.join("trace.jsonl");
    for (handle, path, family) in [
        (&diff_handle, &diff_path, "statement-diff"),
        (&trace_handle, &trace_path, "statement-trace"),
    ] {
        let events = ok(
            &fixture.book,
            &["replay", handle, "--workpaper-out", path.to_str().unwrap()],
        );
        let exported = events.last().unwrap();
        assert_eq!(text(exported, "event"), "workpaper_exported");
        assert_eq!(text(data(exported), "family"), family);
        let written = std::fs::read_to_string(path).unwrap();
        assert!(written.lines().count() > 1, "{family}: {written}");
        let inline = ok(&fixture.book, &["replay", handle, "--workpaper"]);
        assert_eq!(
            text(data(inline.last().unwrap()), "text"),
            written,
            "{family}: the inline text is the file's text"
        );
    }
    {
        let keys = fa::BookKeys::load(&fixture.book.join("book.keys")).unwrap();
        let book =
            fa::Book::open_dir(&fixture.book, keys, fa::Entropy::deterministic(119)).unwrap();
        let reviewer = fa_model::principal_vid("statement-reviewer");
        let capability = fa::Capability::embedded(reviewer, &["read", "produce"]).unwrap();
        let package = book
            .statement_diff_workpaper(reviewer, &capability, &comparison)
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&diff_path).unwrap(),
            package.jsonl()
        );
        let trace_jsonl = book
            .statement_trace_jsonl(reviewer, &capability, &attributed)
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&trace_path).unwrap(), trace_jsonl);
    }
    assert_eq!(head(), at, "workpaper exports publish nothing");
    let refused = fixture.dir.join("bridge-again.jsonl");
    std::fs::copy(&diff_path, &refused).unwrap();
    let (exit, _, _) = run(
        &fixture.book,
        &[
            "replay",
            &diff_handle,
            "--workpaper-out",
            refused.to_str().unwrap(),
        ],
    );
    assert_eq!(exit, 2, "an existing workpaper file is never replaced");

    let at = head();
    for (args, exit, needle) in [
        (
            vec!["diff", "--before-certificate", &b],
            2,
            "needs both --before-certificate and --after-certificate",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--before",
                "1",
            ],
            2,
            "--before selects a frontier",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--branch",
                "scenario:what-if",
            ],
            2,
            "--branch selects a frontier",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--compare",
                "FY2026-P02",
            ],
            2,
            "--compare names the comparative column",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--for",
                "FY2026-P02",
            ],
            8,
            "the certificates answer income-statement for FY2026-P03 with no comparative",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--for",
                "FY2026-P03",
                "--compare",
                "FY2026-P02",
            ],
            8,
            "not the statement --for/--compare/--definition name",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--definition",
                "balance-sheet",
            ],
            8,
            "the certificates answer income-statement",
        ),
        (
            vec![
                "trace",
                "--from-diff",
                &diff_handle,
                "--for",
                "FY2026-P02",
                "--certify",
            ],
            8,
            "the certificates answer income-statement for FY2026-P03",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &b,
                "--after-certificate",
                &a,
                "--max-publications",
                "2",
            ],
            2,
            "start a statement trace",
        ),
        (
            vec!["income-statement", "--before-certificate", &b],
            2,
            "not statement income-statement",
        ),
        (
            vec!["trace", "--from-diff", &diff_handle],
            2,
            "add --certify",
        ),
        (
            vec![
                "trace",
                "--from-diff",
                &diff_handle,
                "--before-certificate",
                &b,
                "--certify",
            ],
            2,
            "one saved comparison",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &a,
                "--after-certificate",
                &b,
            ],
            8,
            "ordered frontiers",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &balance_oid,
                "--after-certificate",
                &a,
            ],
            8,
            "same sequence-selected trunk statement",
        ),
        (
            vec![
                "diff",
                "--before-certificate",
                &diff_handle,
                "--after-certificate",
                &a,
            ],
            8,
            "cannot combine statement-diff and native certificates",
        ),
        (
            vec!["trace", "--from-diff", &a, "--certify"],
            8,
            "--from-diff",
        ),
    ] {
        let args = [&["statement"][..], &args[..]].concat();
        let (code, events, _) = run(&fixture.book, &args);
        assert_eq!(code, exit, "{args:?}: {events:?}");
        assert_eq!(events.len(), 1, "{args:?}: {events:?}");
        assert_eq!(text(&events[0], "event"), "error");
        assert!(events[0].render().contains(needle), "{args:?}: {events:?}");
    }
    assert_eq!(head(), at, "refusals publish nothing");

    // A launch-bound reader bridges retained certificates by digest, but
    // cannot name a host file for one or certify without produce.
    let authority = fa_cli::authority::LaunchAuthority::new(
        fixture.book.clone(),
        None,
        "report-reader",
        fa_cli::authority::LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let bound = |args: &[&str]| {
        let argv: Vec<String> = args
            .iter()
            .chain(&["--json"])
            .map(|arg| (*arg).to_string())
            .collect();
        fa_cli::entry::fa_with_authority(&argv, fa_cli::cli::Files::default(), &authority, true)
    };
    let pair = [
        "statement",
        "diff",
        "--before-certificate",
        &b,
        "--after-certificate",
        &a,
    ];
    let (code, captured) = bound(&pair);
    assert_eq!(code, 0, "{}{}", captured.stdout, captured.stderr);
    let event = json::parse(captured.stdout.lines().next().unwrap()).unwrap();
    assert_eq!(data(&event), data(&by_sequence[0]));
    // `head()` renders the known-at sequence.
    let at_seq: i128 = at.parse().expect("known_at is an integer sequence");
    let accesses = ok(
        &fixture.book,
        &["access", "log", "--since", &at.to_string()],
    );
    assert_eq!(data(&accesses[0]).get("count"), Some(&Json::Int(1)));
    let access = &data(&accesses[0])
        .get("events")
        .and_then(Json::as_arr)
        .unwrap()[0];
    // The registry has no statement subcommands: the command is its family,
    // while the digest binds the exact diff and both retained certificates.
    assert_eq!(text(access, "command"), "statement");
    let canonical_request = [
        "statement",
        "diff",
        "--after-certificate",
        &a,
        "--before-certificate",
        &b,
        "--json",
    ]
    .map(str::to_string);
    let expected_digest = fa::access_log::request_digest(&canonical_request);
    let expected_hex = expected_digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(text(access, "request_digest"), expected_hex);
    assert_eq!(text(access, "principal_name"), "report-reader");
    assert_eq!(access.get("observed_at"), Some(&Json::Int(at_seq)));
    assert_eq!(access.get("recorded_at"), Some(&Json::Int(at_seq + 1)));
    let (code, captured) = bound(&[
        "statement",
        "diff",
        "--before-certificate",
        &b,
        "--after-certificate",
        after_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "{}{}", captured.stdout, captured.stderr);
    assert!(
        captured
            .stdout
            .contains("--after-certificate cannot name a host filesystem path"),
        "{}",
        captured.stdout
    );
    let (code, captured) = bound(&[&pair[..], &["--certify"][..]].concat());
    assert_eq!(code, 7, "{}{}", captured.stdout, captured.stderr);
    assert!(captured.stdout.contains("produce"), "{}", captured.stdout);
    assert_eq!(
        head(),
        (at_seq + 1).to_string(),
        "only the admitted read's AccessEvent was published"
    );
}

#[test]
fn comparison_scope_and_certification_authority_are_never_silently_ignored() {
    let fixture = Fixture::new();
    for extra in [
        vec!["--known-at", "HEAD"],
        vec!["--as-known-at", "HEAD"],
        vec!["--max-publications", "1"],
    ] {
        let mut args = vec![
            "statement",
            "diff",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            "1",
        ];
        args.extend(extra);
        let (exit, events, _) = run(&fixture.book, &args);
        assert_eq!(exit, 2, "{args:?}: {events:?}");
        assert_eq!(events.len(), 1);
        assert_eq!(text(&events[0], "event"), "error");
    }
    let authority = fa_cli::authority::LaunchAuthority::new(
        fixture.book.clone(),
        None,
        "report-reader",
        fa_cli::authority::LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let args = [
        "statement",
        "diff",
        "--definition",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--before",
        "1",
        "--certify",
        "--json",
    ]
    .map(String::from);
    let (exit, captured) =
        fa_cli::entry::fa_with_authority(&args, fa_cli::cli::Files::default(), &authority, true);
    assert_eq!(exit, 7, "{}{}", captured.stdout, captured.stderr);
    let events: Vec<_> = captured
        .stdout
        .lines()
        .map(|line| json::parse(line).unwrap())
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(text(&events[0], "event"), "error");
    assert!(captured.stdout.contains("produce"));
}

#[test]
fn generic_aging_artifacts_replay_by_digest_and_export_through_the_held_dispatcher() {
    let fixture = Fixture::new();
    let keys = fa::BookKeys::load(&fixture.book.join("book.keys")).unwrap();
    let mut book =
        fa::Book::open_dir(&fixture.book, keys.clone(), fa::Entropy::deterministic(117)).unwrap();
    let principal = fa_model::principal_vid("aging-producer");
    let capability = fa::Capability::embedded(principal, &["read", "produce"]).unwrap();
    let certified = book
        .certify_effective_date_aging(
            principal,
            &capability,
            &fa::AgingRequest {
                account: None,
                effective_through: fa_time::DateDay::parse("2026-03-31").unwrap(),
                known_at: None,
                buckets: fa::AgingBuckets::thirty_day(),
            },
        )
        .unwrap()
        .unwrap();
    let artifact = fa::ReportArtifact::try_from(&certified.certificate).unwrap();
    let bytes = artifact.canonical_bytes().unwrap();
    let retained = book
        .retain_report_artifact(principal, &capability, &bytes, Some(artifact.digest()))
        .unwrap()
        .unwrap();
    assert_eq!(&retained.digest, artifact.digest());
    let handle = format!(
        "C:{}",
        artifact
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    drop(book);
    let output = fixture.dir.join("aging.report");
    let replay = ok(
        &fixture.book,
        &["replay", &handle, "--output", output.to_str().unwrap()],
    );
    assert_eq!(replay.len(), 2);
    assert_eq!(text(&replay[0], "event"), "aging");
    assert_eq!(text(&replay[1], "event"), "report_replayed");
    assert_eq!(text(data(&replay[1]), "family"), "effective-date-aging");
    assert_eq!(std::fs::read(output).unwrap(), artifact.output());
    // Aging has a freshness law (9f30e90): nothing in its selector was
    // recorded after the certificate, so the retained artifact is Current.
    let (exit, events, _) = run(&fixture.book, &["certificate", "status", &handle]);
    assert_eq!(exit, 0, "{events:?}");
    assert_eq!(events.len(), 1);
    assert_eq!(text(&events[0], "event"), "certificate_status");
    assert_eq!(text(data(&events[0]), "status"), "Current");
    assert_eq!(
        data(&events[0]).get("later_entries"),
        Some(&Json::Arr(Vec::new()))
    );

    let mut book =
        fa::Book::open_dir(&fixture.book, keys, fa::Entropy::deterministic(118)).unwrap();
    let head_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let original_head = book.head(&head_cap).unwrap().unwrap();
    let args = ["replay".to_string(), handle.clone(), "--json".into()];
    let (exit, captured) = fa_cli::cli::run_for_daemon(
        &args,
        &mut book,
        fixture.book.clone(),
        None,
        None,
        fa_cli::cli::Stdin::Missing,
        true,
    );
    assert_eq!(exit, 0, "{}{}", captured.stdout, captured.stderr);
    let events: Vec<_> = captured
        .stdout
        .lines()
        .map(|line| {
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(text(&events[0], "event"), "aging");
    assert_eq!(data(&events[0]), data(&replay[0]));
    assert_eq!(text(data(&events[1]), "family"), "effective-date-aging");
    assert_eq!(
        data(&events[1]).get("output_digest"),
        data(&replay[1]).get("output_digest")
    );
    assert_eq!(book.head(&head_cap).unwrap().unwrap(), original_head);

    // The new output flag follows the same daemon file-containment admission
    // as every other output path, before the replay handler can create a file.
    let escaped = fixture.dir.join("daemon-must-not-create.report");
    let args = [
        "replay".to_string(),
        handle,
        "--output".into(),
        escaped.to_str().unwrap().into(),
        "--json".into(),
    ];
    let (exit, captured) = fa_cli::cli::run_for_daemon(
        &args,
        &mut book,
        fixture.book.clone(),
        None,
        None,
        fa_cli::cli::Stdin::Missing,
        true,
    );
    assert_eq!(exit, 2, "{}{}", captured.stdout, captured.stderr);
    assert_eq!(captured.stdout.lines().count(), 1);
    assert!(!escaped.exists());
    assert_eq!(book.head(&head_cap).unwrap().unwrap(), original_head);
}

/// `fa statement lint` (plan §12.1, FA-INV-04): a definition partitions the
/// chart a statement folds, or names the leaves it does not. The built-in
/// balance sheet maps whole account types; the small-company preset places
/// accounts by role (fa-r8zg.36), so it does not fit a chart without roles,
/// an account with the roles of two lines is mapped twice, and an account
/// number decides nothing.
#[test]
fn statement_lint_reports_the_mapping_partition_of_the_chart() {
    let f = Fixture::new();
    let lint = |book: &Path, args: &[&str]| -> Json {
        let mut argv = vec!["statement", "lint"];
        argv.extend_from_slice(args);
        let events = ok(book, &argv);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(text(&events[0], "event"), "statement_lint");
        data(&events[0]).clone()
    };
    let strings = |value: &Json, key: &str| -> Vec<String> {
        array(value, key)
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    let int = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("{key}: {other:?}"),
    };

    let builtin = lint(&f.book, &["--definition", "balance-sheet"]);
    assert_eq!(builtin.get("clean"), Some(&Json::Bool(true)));
    assert_eq!(
        (
            int(&builtin, "covered_leaves"),
            int(&builtin, "mapped_leaves")
        ),
        (7, 7)
    );
    assert!(
        array(&builtin, "mappings")
            .iter()
            .any(|m| text(m, "account") == "1000" && text(m, "line") == "assets")
    );

    let absorbed = |value: &Json| -> Vec<(String, String)> {
        array(value, "absorbed")
            .iter()
            .map(|a| (text(a, "account").to_string(), text(a, "line").to_string()))
            .collect()
    };
    // This chart assigns no role, so the preset cannot place its accounts.
    let small = ["--definition", "us_gaap_small_company_balance_sheet"];
    let unroled = lint(&f.book, &small);
    assert_eq!(unroled.get("clean"), Some(&Json::Bool(false)));
    assert!(
        strings(&unroled, "missing_roles").contains(&"cash".to_string()),
        "{unroled:?}"
    );
    for (account, role) in [
        ("1000", "cash"),
        ("1100", "cash"),
        ("3000", "contributed_capital"),
    ] {
        ok(&f.book, &["chart", "role", account, role]);
    }
    let preset = lint(&f.book, &small);
    assert_eq!(preset.get("clean"), Some(&Json::Bool(true)), "{preset:?}");
    assert_eq!(int(&preset, "mapped_leaves"), 7);
    assert!(strings(&preset, "missing_roles").is_empty());
    assert!(absorbed(&preset).is_empty(), "{preset:?}");
    // Roles nobody holds leave their lines empty; the lint names both.
    assert!(strings(&preset, "unheld_roles").contains(&"receivable".to_string()));
    assert_eq!(
        strings(&preset, "empty_lines"),
        [
            "accounts_receivable",
            "inventory",
            "other_current_assets",
            "ppe_net",
            "other_assets",
            "accounts_payable",
            "accrued_liabilities",
            "current_debt",
            "other_current_liabilities",
            "long_term_debt",
            "other_liabilities"
        ]
    );

    // A book whose chart numbers a liability in the cash range, and whose
    // cash account also holds the inventory role.
    let dir = temporary();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Lint fixture"]);
    let created = ok(&book, &["book", "info"]);
    let before_chart = int(created[0].get("coordinate").unwrap(), "known_at").to_string();
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1050","name":"Customer deposits","type":"Liability","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"}]}"#).unwrap();
    ok(&book, &["chart", "import", chart.to_str().unwrap()]);
    for role in ["cash", "inventory"] {
        ok(&book, &["chart", "role", "1000", role]);
    }
    let found = lint(&book, &small);
    assert_eq!(found.get("clean"), Some(&Json::Bool(false)));
    let overlaps = array(&found, "multiply_mapped_leaves");
    assert_eq!(overlaps.len(), 1, "{found:?}");
    assert_eq!(text(&overlaps[0], "account"), "1000");
    assert_eq!(strings(&overlaps[0], "lines"), ["cash", "inventory"]);
    assert_eq!(int(&found, "mapped_leaves"), 2);
    // The deposits stay a liability whatever their number says, and the lint
    // tells the reader which accounts are on a line for want of a role.
    let resting = |account: &str, line: &str| (account.to_string(), line.to_string());
    assert_eq!(
        absorbed(&found),
        [
            resting("1050", "other_liabilities"),
            resting("3000", "retained_earnings")
        ]
    );
    // Without the second role the chart fits.
    ok(&book, &["chart", "role", "1000", "inventory", "--remove"]);
    let fits = lint(&book, &small);
    assert_eq!(fits.get("clean"), Some(&Json::Bool(true)), "{fits:?}");
    assert_eq!(int(&fits, "mapped_leaves"), 3);
    // The built-in definition still partitions this chart by type.
    let typed = lint(&book, &["--definition", "balance-sheet"]);
    assert_eq!(typed.get("clean"), Some(&Json::Bool(true)));
    // Before the chart existed, nothing was covered.
    let empty = lint(
        &book,
        &[
            "--definition",
            "us_gaap_small_company_balance_sheet",
            "--as-known-at",
            &before_chart,
        ],
    );
    assert_eq!(int(&empty, "covered_leaves"), 0);
    assert_eq!(empty.get("clean"), Some(&Json::Bool(true)));

    // An unknown definition is refused; report flags are usage errors.
    let (exit, events, _) = run(&book, &["statement", "lint", "--definition", "cash-flow"]);
    assert_eq!(exit, 3, "{events:?}");
    assert!(text(data(&events[0]), "message").contains("us_gaap_small_company_balance_sheet"));
    let (exit, _, _) = run(
        &book,
        &[
            "statement",
            "lint",
            "--definition",
            "balance-sheet",
            "--for",
            "FY2026-P03",
        ],
    );
    assert_eq!(exit, 2);
    let (exit, _, _) = run(&book, &["statement", "lint"]);
    assert_eq!(exit, 2);
}

/// Plan §12.1 presentation rounding on the CLI: `--present-in units` adds a
/// statement_presented event after the exact statement. Unclosed revenue
/// 190.60 USD and expenses 35.40 USD present as 191 and 35 (HalfEven), while
/// their difference, 155.20 USD, presents as 155: an explicit -1
/// Presentation rounding line sits right before unclosed earnings, so the
/// presented column foots. Under Floor the parts sum to the total and no
/// residual line appears. JPY (scale 0) presents unchanged.
#[test]
fn statement_presented_in_units_foots_with_an_explicit_residual_line() {
    let f = Fixture::new();
    f.post("cents-sale", "2026-03-12", "1000", "4000", "0.60 USD");
    f.post("cents-rent", "2026-03-13", "6000", "1000", "0.40 USD");
    let present = |extra: &[&str]| -> (Json, Json) {
        let mut argv = vec!["statement", "balance-sheet", "--for", "FY2026-P03"];
        argv.extend_from_slice(extra);
        let events = ok(&f.book, &argv);
        let names: Vec<&str> = events.iter().map(|e| text(e, "event")).collect();
        assert_eq!(names, ["statement", "statement_presented"], "{events:?}");
        (events[0].clone(), data(&events[1]).clone())
    };
    let block = |presented: &Json, unit: &str| -> Json {
        array(presented, "units")
            .iter()
            .find(|u| text(u, "unit") == unit)
            .unwrap_or_else(|| panic!("no {unit} block"))
            .clone()
    };
    let ints = |line: &Json| -> Vec<i128> {
        array(line, "presented")
            .iter()
            .map(|v| match v {
                Json::Int(n) => *n,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let int = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("{key}: {other:?}"),
    };

    let (exact, presented) = present(&["--present-in", "units"]);
    assert_eq!(text(&presented, "present_in"), "units");
    assert_eq!(text(&presented, "rounding_law"), "HalfEven");
    assert_eq!(text(&presented, "definition"), "balance-sheet");
    let usd = block(&presented, "USD");
    assert_eq!(int(&usd, "divisor"), 100);
    let lines = array(&usd, "lines");
    let at = |code: &str| {
        lines
            .iter()
            .position(|l| text(l, "code") == code)
            .unwrap_or_else(|| panic!("no line {code}"))
    };
    let revenue = &lines[at("unclosed_revenue")];
    let expense = &lines[at("unclosed_expense")];
    let earnings = at("unclosed_earnings");
    let residual = at("unclosed_earnings_presentation_rounding");
    assert_eq!(ints(revenue), [191]);
    assert_eq!(ints(expense), [35]);
    assert_eq!(ints(&lines[earnings]), [155]);
    assert_eq!(
        residual + 1,
        earnings,
        "the residual line precedes its total"
    );
    assert_eq!(lines[residual].get("residual"), Some(&Json::Bool(true)));
    assert_eq!(ints(&lines[residual]), [-1]);
    assert_eq!(
        ints(revenue)[0] - ints(expense)[0] + ints(&lines[residual])[0],
        ints(&lines[earnings])[0],
        "the presented column foots"
    );
    assert_eq!(
        array(revenue, "rounding_error")[0].as_str(),
        Some("0.40 USD"),
        "191 presented against 190.60 exact"
    );
    assert!(
        lines
            .iter()
            .filter(|l| l.get("residual") == Some(&Json::Bool(true)))
            .count()
            == 1,
        "only the one total whose parts disagree gets a residual line"
    );
    let jpy = block(&presented, "JPY");
    assert_eq!(int(&jpy, "divisor"), 1);
    assert!(
        array(&jpy, "lines")
            .iter()
            .all(|l| l.get("residual") == Some(&Json::Bool(false)))
    );
    // The exact statement is the same with or without the presentation.
    let plain = ok(
        &f.book,
        &["statement", "balance-sheet", "--for", "FY2026-P03"],
    );
    assert_eq!(plain.len(), 1, "no presentation unless asked: {plain:?}");
    assert_eq!(data(&plain[0]), data(&exact));

    // The document consumes the same typed rounded rows as the JSON event.
    // Neither native unit is rescaled into the other, and the residual still
    // immediately precedes its rounded total.
    let render = || {
        ok(
            &f.book,
            &[
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--present-in",
                "units",
                "--render",
                "md",
            ],
        )
    };
    let documents = render();
    assert_eq!(
        documents
            .iter()
            .map(|e| text(e, "event"))
            .collect::<Vec<_>>(),
        ["statement", "statement_presented", "rendered"]
    );
    assert_eq!(data(&documents[0]), data(&exact));
    assert_eq!(data(&documents[1]), &presented);
    let md = text(data(&documents[2]), "markdown");
    assert!(
        md.contains("USD units; HalfEven") && md.contains("JPY units; HalfEven"),
        "{md}"
    );
    let rows = md
        .lines()
        .filter(|row| row.starts_with('|'))
        .collect::<Vec<_>>();
    let residual_at = rows
        .iter()
        .position(|row| row.contains("unclosed_earnings_presentation_rounding"))
        .unwrap();
    assert!(rows[residual_at].contains("-1"));
    assert!(rows[residual_at + 1].contains("unclosed_earnings"));
    assert!(rows[residual_at + 1].contains("155"));
    assert!(md.contains("accounting certificates bind the exact statement amounts"));
    assert_eq!(
        data(&documents[2]),
        data(&render()[2]),
        "repeat render is byte deterministic"
    );

    let certified = ok(
        &f.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    let prefix = data(&certified[0]).get("known_at").unwrap().render();
    let rendered_certificate = ok(
        &f.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--certify",
            "--as-known-at",
            &prefix,
            "--present-in",
            "units",
            "--render",
            "md",
        ],
    );
    assert_eq!(data(&certified[0]), data(&rendered_certificate[0]));
    let certificate = |events: &[Json]| {
        events
            .iter()
            .find(|event| text(event, "event") == "report_certificate")
            .unwrap()
            .get("data")
            .unwrap()
            .clone()
    };
    assert_eq!(
        certificate(&certified),
        certificate(&rendered_certificate),
        "presentation does not change the exact accounting certificate"
    );

    // Floor presents 190 and 35, whose difference is the presented 155.
    let (_, floor) = present(&["--present-in", "units", "--rounding", "Floor"]);
    assert_eq!(text(&floor, "rounding_law"), "Floor");
    assert!(
        array(&block(&floor, "USD"), "lines")
            .iter()
            .all(|l| l.get("residual") == Some(&Json::Bool(false)))
    );
    let floor_document = ok(
        &f.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--present-in",
            "units",
            "--rounding",
            "Floor",
            "--render",
            "md",
        ],
    );
    assert_eq!(data(&floor_document[1]), &floor);
    let floor_md = text(data(&floor_document[2]), "markdown");
    assert!(floor_md.contains("USD units; Floor"));
    assert!(
        !floor_md.contains("Presentation rounding"),
        "the selected law needs no residual: {floor_md}"
    );

    // Planted refusals publish nothing: usage, exit 2.
    for planted in [
        vec!["--rounding", "Floor"],
        vec!["--present-in", "dozens"],
        vec!["--present-in", "units", "--rounding", "Sideways"],
    ] {
        let mut argv = vec!["statement", "balance-sheet", "--for", "FY2026-P03"];
        argv.extend_from_slice(&planted);
        let (code, events, _) = run(&f.book, &argv);
        assert_eq!(code, 2, "{planted:?}: {events:?}");
        assert_eq!(events.len(), 1, "{planted:?}: {events:?}");
        assert_eq!(text(&events[0], "event"), "error");
    }
}

/// fa-doa9: the FFIEC 041 RC/RI and FR Y-9C HC schedules partition the
/// shipped us-bank-call-report chart. `fa statement lint` maps every covered
/// leaf to exactly one schedule line, including the leaves the earlier
/// two-digit convention misplaced:
/// - noninterest-bearing balances (1110) are RCON0081, not RCON0071;
/// - the allowance (1430) is RCON3123, subtracted, not added to loans;
/// - federal funds purchased (2210) are other liabilities, not deposits;
/// - common stock (3200) and surplus (3300) land on their lines;
/// - interest on balances due (4140) and realized AFS gains (4620) have
///   their own RI lines.
///
/// Planted negative: a revenue leaf the RI schedule has no line for (4630) is
/// reported unmapped, and the lint is not clean.
#[test]
fn call_report_schedules_partition_the_bank_template() {
    let dir = temporary();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Call report"]);
    ok(
        &book,
        &["chart", "import", "--template", "us-bank-call-report"],
    );
    let lint = |book: &Path, definition: &str| -> Json {
        let events = ok(book, &["statement", "lint", "--definition", definition]);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(text(&events[0], "event"), "statement_lint");
        data(&events[0]).clone()
    };
    let count = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("{key}: {other:?}"),
    };
    let line_of = |value: &Json, account: &str| -> String {
        array(value, "mappings")
            .iter()
            .find(|m| text(m, "account") == account)
            .map(|m| text(m, "line").to_string())
            .unwrap_or_default()
    };
    for (definition, expected) in [
        (
            "ffiec_041_schedule_rc_2026q1",
            &[
                ("1110", "RCON0081"),
                ("1120", "RCON0071"),
                ("1220", "RCON1773"),
                ("1410", "RCON2122"),
                ("1430", "RCON3123"),
                ("1310", "RCON2145"),
                ("2110", "RCON2200"),
                ("2210", "RCON2930"),
                ("2400", "RCON3190"),
                ("3200", "RCON3230"),
                ("3300", "RCON3839"),
                ("3400", "RCON3632"),
            ][..],
        ),
        (
            "fr_y9c_schedule_hc_2026q1",
            &[("1110", "BHCK0081"), ("2210", "BHCK2930")][..],
        ),
        (
            "ffiec_041_schedule_ri_2026q1",
            &[
                ("4110", "RIAD4010"),
                ("4140", "RIAD4115"),
                ("4150", "RIAD4065"),
                ("4170", "RIAD4020"),
                ("4520", "RIAD4079"),
                ("4610", "RIAD3521"),
                ("4620", "RIAD3196"),
                ("5220", "RIAD4180"),
                ("5240", "RIAD4200"),
                ("5400", "RIADJJ33"),
                ("5710", "RIAD4093"),
                ("5900", "RIAD4302"),
            ][..],
        ),
    ] {
        let report = lint(&book, definition);
        assert_eq!(
            report.get("clean"),
            Some(&Json::Bool(true)),
            "{definition}: {report:?}"
        );
        assert!(count(&report, "covered_leaves") > 0, "{definition}");
        assert_eq!(
            count(&report, "mapped_leaves"),
            count(&report, "covered_leaves"),
            "{definition}"
        );
        for (account, line) in expected {
            assert_eq!(line_of(&report, account), *line, "{definition}: {account}");
        }
    }

    // Planted: a revenue leaf the RI schedule has no line for.
    let extra = dir.join("extra.json");
    std::fs::write(
        &extra,
        r#"{"code":"4630","name":"Unrealized gains on equity securities","type":"Revenue","unit":"USD"}"#,
    )
    .unwrap();
    ok(
        &book,
        &[
            "chart",
            "open",
            extra.to_str().unwrap(),
            "--opened",
            "2026-01-01",
        ],
    );
    let report = lint(&book, "ffiec_041_schedule_ri_2026q1");
    assert_eq!(report.get("clean"), Some(&Json::Bool(false)), "{report:?}");
    let unmapped: Vec<&str> = array(&report, "unmapped_leaves")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(unmapped, ["4630"], "{report:?}");
}

/// fa-doa9: `fa statement regulatory` evaluates the FFIEC 041 RC and RI
/// schedules over a bank book built on the us-bank-call-report template,
/// certifies them, replays them byte for byte and reports later relevant
/// entries. Every amount below is hand-computed from the six entries:
/// - capital 1,000.00 into 1110;
/// - deposits 5,000.00 into 1120;
/// - a 4,000.00 loan out of 1120;
/// - a 40.00 provision into the allowance;
/// - 120.00 loan interest received;
/// - 30.00 deposit interest paid.
///
/// Planted negatives: a quarter without its own instructions and an
/// unregistered form are refused naming the registered schedules; a covered
/// revenue leaf the RI schedule has no line for refuses the schedule.
#[test]
fn call_report_rc_ri_certified() {
    let dir = temporary();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Call report bank"]);
    ok(
        &book,
        &["chart", "import", "--template", "us-bank-call-report"],
    );
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    for period in ["FY2026-P01", "FY2026-P02", "FY2026-P03", "FY2026-P04"] {
        ok(&book, &["period", "open", period]);
    }
    let source = dir.join("source.txt");
    std::fs::write(&source, b"Call report test source: bank ledger entries").unwrap();
    let doc = ok(
        &book,
        &[
            "document",
            "add",
            source.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&doc[0]), "oid").to_string();
    let post = |key: &str, day: &str, debit: &str, credit: &str, amount: &str| {
        let path = dir.join(format!("{key}.json"));
        std::fs::write(&path, format!(r#"{{"idempotency_key":"{key}","effective_date":"{day}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]}}"#)).unwrap();
        ok(
            &book,
            &[
                "post",
                "--intent",
                path.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
    };
    for (key, day, debit, credit, amount) in [
        ("capital", "2026-01-05", "1110", "3200", "1000.00 USD"),
        ("deposits", "2026-01-10", "1120", "2120", "5000.00 USD"),
        ("loan", "2026-02-01", "1420", "1120", "4000.00 USD"),
        ("provision", "2026-02-28", "5400", "1430", "40.00 USD"),
        (
            "interest-income",
            "2026-03-31",
            "1120",
            "4110",
            "120.00 USD",
        ),
        (
            "interest-expense",
            "2026-03-31",
            "5210",
            "1120",
            "30.00 USD",
        ),
    ] {
        post(key, day, debit, credit, amount);
    }
    let usd = |amount: &str| vec![Json::Str(format!("{amount} USD"))];
    let regulatory = |schedule: &str, periods: &[&str], certify: bool| -> Vec<Json> {
        let mut args = vec![
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            schedule,
            "--quarter",
            "2026Q1",
        ];
        for period in periods {
            args.extend(["--for", period]);
        }
        if certify {
            args.push("--certify");
        }
        ok(&book, &args)
    };

    // RC, stock through March 31, uncertified.
    let rc = regulatory("RC", &["FY2026-P03"], false);
    assert_eq!(rc.len(), 2, "{rc:?}");
    assert_eq!(text(&rc[0], "event"), "statement");
    assert_eq!(rc[0].get("certificate"), Some(&Json::Null));
    let statement = data(&rc[0]);
    assert_eq!(text(statement, "name"), "ffiec_041_schedule_rc_2026q1");
    assert_eq!(text(&array(statement, "columns")[0], "mode"), "stock");
    for (code, amount) in [
        ("RCON0081", "1000.00"),
        ("RCON0071", "1090.00"),
        ("RCON2122", "4000.00"),
        ("RCON3123", "40.00"),
        ("RCONB529", "3960.00"),
        ("RCON2170", "6050.00"),
        ("RCON2200", "5000.00"),
        ("RCON2948", "5000.00"),
        ("RCON3230", "1000.00"),
        ("RCON3632", "50.00"),
        ("RCON3210", "1050.00"),
        ("RCON3300", "6050.00"),
        ("rc_balance_check", "0.00"),
    ] {
        assert_eq!(line(statement, code, "USD"), usd(amount), "{code}");
    }
    assert_eq!(text(&rc[1], "event"), "regulatory_schedule");
    let schedule = data(&rc[1]);
    assert_eq!(text(schedule, "form"), "FFIEC041");
    assert_eq!(text(schedule, "schedule"), "RC");
    assert_eq!(text(schedule, "instruction_version"), "FFIEC-041-2026Q1");
    assert_eq!(text(schedule, "edit_selector"), "FFIEC041:RC@2026Q1");
    assert_eq!(schedule.get("edit_ids_published"), Some(&Json::Bool(false)));
    assert_eq!(
        schedule.get("instrument_inputs_read"),
        Some(&Json::Bool(false))
    );
    assert_eq!(array(schedule, "declared_inputs").len(), 2);
    assert_eq!(schedule.get("validity_failed"), Some(&Json::Int(0)));
    assert_eq!(schedule.get("quality_failed"), Some(&Json::Int(0)));
    let rows = array(schedule, "edit_rows");
    let quality = rows
        .iter()
        .find(|row| text(row, "edit_id") == "FFIEC041-RC-Q001" && text(row, "unit") == "USD")
        .unwrap_or_else(|| panic!("the loans-versus-allowance quality edit: {rows:?}"));
    assert_eq!(text(quality, "lhs"), "4000.00 USD");
    assert_eq!(text(quality, "rhs"), "40.00 USD");
    assert_eq!(text(quality, "delta"), "3960.00 USD");
    assert_eq!(quality.get("passed"), Some(&Json::Bool(true)));

    // Certified RC: the same two events, then the certificate; replay
    // re-runs both byte for byte.
    let certified = regulatory("RC", &["FY2026-P03"], true);
    assert_eq!(certified.len(), 3, "{certified:?}");
    assert_eq!(text(&certified[2], "event"), "report_certificate");
    let rc_oid = text(data(&certified[2]), "oid").to_string();
    assert_eq!(text(&certified[0], "certificate"), rc_oid);
    assert_eq!(data(&certified[0]), data(&rc[0]));
    assert_eq!(data(&certified[1]), data(&rc[1]));
    let rc_handle = format!("C:{rc_oid}");
    assert_eq!(
        ok(&book, &["replay", &rc_handle]),
        certified[..2].to_vec(),
        "replay prints the certified schedule byte for byte"
    );

    // RI, year to date: the activity of every --for period.
    let ri = regulatory("RI", &["FY2026-P01", "FY2026-P02", "FY2026-P03"], true);
    assert_eq!(ri.len(), 3, "{ri:?}");
    let income = data(&ri[0]);
    assert_eq!(text(income, "name"), "ffiec_041_schedule_ri_2026q1");
    let column = &array(income, "columns")[0];
    assert_eq!(text(column, "mode"), "activity");
    assert_eq!(array(column, "periods").len(), 3);
    for (code, amount) in [
        ("RIAD4010", "120.00"),
        ("RIAD4107", "120.00"),
        ("RIAD4170", "30.00"),
        ("RIAD4073", "30.00"),
        ("RIAD4074", "90.00"),
        ("RIADJJ33", "40.00"),
        ("RIAD4301", "50.00"),
        ("RIAD4302", "0.00"),
        ("RIAD4340", "50.00"),
    ] {
        assert_eq!(line(income, code, "USD"), usd(amount), "{code}");
    }
    // RI's net income is RC's unclosed earnings at the same frontier.
    assert_eq!(
        line(income, "RIAD4340", "USD"),
        line(statement, "RCON3632", "USD")
    );
    assert_eq!(data(&ri[1]).get("validity_failed"), Some(&Json::Int(0)));
    let ri_oid = text(data(&ri[2]), "oid").to_string();
    let ri_handle = format!("C:{ri_oid}");
    assert_eq!(ok(&book, &["replay", &ri_handle]), ri[..2].to_vec());

    // Status: an April entry is outside both; a March deposit changes RC
    // (stock) but not RI; backdated March interest changes both.
    let status = |handle: &str| -> String {
        let events = ok(&book, &["certificate", "status", handle]);
        text(data(&events[0]), "status").to_string()
    };
    assert_eq!(status(&rc_handle), "Current");
    assert_eq!(status(&ri_handle), "Current");
    post("april-deposit", "2026-04-02", "1110", "2110", "10.00 USD");
    assert_eq!(status(&rc_handle), "Current");
    assert_eq!(status(&ri_handle), "Current");
    post("march-deposit", "2026-03-15", "1110", "2110", "25.00 USD");
    assert_eq!(status(&rc_handle), "SupersededBy");
    assert_eq!(status(&ri_handle), "Current");
    post("march-interest", "2026-03-20", "1120", "4110", "5.00 USD");
    assert_eq!(status(&ri_handle), "SupersededBy");
    // Later entries never change a retained schedule's replay.
    assert_eq!(ok(&book, &["replay", &rc_handle]), certified[..2].to_vec());
    assert_eq!(ok(&book, &["replay", &ri_handle]), ri[..2].to_vec());

    // Planted: no quarter borrows another's instructions, and an
    // unregistered form is not guessed.
    for (form, quarter, needle) in [
        (
            "041",
            "2026Q3",
            "no 041 schedule RC is registered for 2026Q3",
        ),
        ("031", "2026Q1", "unknown regulatory form `031`"),
    ] {
        let (exit, events, _) = run(
            &book,
            &[
                "statement",
                "regulatory",
                "--form",
                form,
                "--schedule",
                "RC",
                "--quarter",
                quarter,
                "--for",
                "FY2026-P03",
            ],
        );
        assert_eq!(exit, 3, "{form} {quarter}: {events:?}");
        assert_eq!(events.len(), 1, "{events:?}");
        let error = data(&events[0]);
        assert!(text(error, "message").contains(needle), "{error:?}");
        assert!(
            text(error, "fix").contains("--form 041 --schedule RC --quarter 2026Q1"),
            "{error:?}"
        );
    }
    // Planted: a covered revenue leaf no RI line maps refuses the schedule.
    let extra = dir.join("extra.json");
    std::fs::write(
        &extra,
        r#"{"code":"4630","name":"Unrealized gains on equity securities","type":"Revenue","unit":"USD"}"#,
    )
    .unwrap();
    ok(
        &book,
        &[
            "chart",
            "open",
            extra.to_str().unwrap(),
            "--opened",
            "2026-01-01",
        ],
    );
    let (exit, events, _) = run(
        &book,
        &[
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            "RI",
            "--quarter",
            "2026Q1",
            "--for",
            "FY2026-P03",
        ],
    );
    assert_eq!(exit, 3, "{events:?}");
    assert!(
        text(data(&events[0]), "message").contains("4630"),
        "{events:?}"
    );
}

/// fa-doa9: the edits come from registries/regulatory_edits/, and `--edit`
/// runs only the registered edits it names. Planted: an edit id the
/// registry does not hold is refused (exit 3), naming the registered ids,
/// and `--edit` with `--certify` is a usage error, because a certified
/// schedule's replay runs every edit.
#[test]
fn call_report_edits_select_by_registered_id() {
    let dir = temporary();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Call report edits"]);
    ok(
        &book,
        &["chart", "import", "--template", "us-bank-call-report"],
    );
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    let rc = |extra: &[&str]| {
        let mut args = vec![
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
        ];
        args.extend_from_slice(extra);
        run(&book, &args)
    };

    let (exit, all, _) = rc(&[]);
    assert_eq!(exit, 0, "{all:?}");
    let every = data(&all[1]);
    assert_eq!(text(every, "edit_selector"), "FFIEC041:RC@2026Q1");
    assert_eq!(every.get("edit_ids_published"), Some(&Json::Bool(false)));
    let ids = |schedule: &Json| -> Vec<String> {
        let mut ids: Vec<String> = array(schedule, "edit_rows")
            .iter()
            .map(|row| text(row, "edit_id").to_string())
            .collect();
        ids.dedup();
        ids
    };
    assert_eq!(
        ids(every),
        [
            "FFIEC041-RC-V001",
            "FFIEC041-RC-V002",
            "FFIEC041-RC-V003",
            "FFIEC041-RC-Q001"
        ]
    );

    let (exit, one, _) = rc(&["--edit", "FFIEC041-RC-Q001"]);
    assert_eq!(exit, 0, "{one:?}");
    let selected = data(&one[1]);
    assert_eq!(ids(selected), ["FFIEC041-RC-Q001"]);
    assert_eq!(selected.get("validity_passed"), Some(&Json::Int(0)));

    let (exit, refused, _) = rc(&["--edit", "FFIEC041-RC-V999"]);
    assert_eq!(exit, 3, "{refused:?}");
    let error = data(&refused[0]);
    assert!(
        text(error, "message")
            .contains("edit `FFIEC041-RC-V999` is not registered for FFIEC041:RC@2026Q1"),
        "{error:?}"
    );
    assert!(text(error, "fix").contains("FFIEC041-RC-Q001"), "{error:?}");

    let (exit, usage, _) = rc(&["--edit", "FFIEC041-RC-Q001", "--certify"]);
    assert_eq!(exit, 2, "{usage:?}");
}

#[test]
fn pinned_and_scoped_reads_admit_at_pin_and_refuse_pre_stamp_without_access_or_cert_files() {
    let f = Fixture::bank();
    let post = |key: &str, date: &str, amount: &str| {
        let intent = f.dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"1110","amount":"{amount} USD"}},{{"side":"credit","account":"4110","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        let events = ok(
            &f.book,
            &[
                "post",
                "--intent",
                intent.to_str().unwrap(),
                "--evidence",
                &f.evidence,
            ],
        );
        events.into_iter().next().unwrap()
    };
    let int_field = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("missing int {key}: {other:?} in {value:?}"),
    };
    let head = || {
        let info = ok(&f.book, &["book", "info"]).into_iter().next().unwrap();
        int_field(info.get("coordinate").unwrap(), "known_at")
    };
    let issue = |holder: &str, ops: &[&str], scope: &[&str]| -> String {
        let token = f.dir.join(format!("{holder}.token"));
        let token_str = token.to_str().unwrap().to_string();
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--out",
            token_str.as_str(),
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        args.extend_from_slice(scope);
        ok(&f.book, &args);
        token_str
    };
    let run_in = |args: &[&str]| -> (i32, Vec<Json>, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&f.dir)
            .args(["--book", "book"])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let text = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let registry = fa_cli::verbs::registry().expect("verb registry");
        let events = text
            .lines()
            .map(|line| {
                registry
                    .check_line(line)
                    .unwrap_or_else(|error| panic!("args={args:?}: schema: {error:?}\n{line}"));
                json::parse(line).expect("robot JSON")
            })
            .collect();
        (
            output.status.code().unwrap_or(-1),
            events,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let refused_unstamped = |args: &[&str], expected_msg: &str| {
        let (exit, events, stderr) = run_in(args);
        assert_eq!(exit, 7, "args={args:?}\n{events:?}\n{stderr}");
        assert_eq!(events.len(), 1, "args={args:?}\n{events:?}");
        let event = &events[0];
        assert_eq!(text(event, "event"), "error", "{event:?}");
        assert_eq!(text(data(event), "refusal_id"), "FA-REF-011", "{event:?}");
        assert!(
            text(data(event), "message").contains(expected_msg),
            "args={args:?}: expected `{expected_msg}` in {event:?}"
        );
        assert_eq!(
            event.get("book"),
            Some(&Json::Null),
            "pre-stamp refusal must not disclose book: args={args:?}\n{event:?}"
        );
        assert_eq!(
            event.get("coordinate"),
            Some(&Json::Null),
            "pre-stamp refusal must not disclose HEAD coordinate: args={args:?}\n{event:?}"
        );
    };

    let march = post("w23-march", "2026-03-10", "5.00");
    let march_vid = text(data(&march), "vid").to_string();
    let pin = int_field(data(&march), "recorded_at");
    let pin_text = pin.to_string();
    let past_pin = (pin + 1).to_string();
    let zero_digest = "0000000000000000000000000000000000000000000000000000000000000000";
    post("w23-april", "2026-04-10", "7.00");

    let pinned = issue("w23-pinned", &["read"], &["--known-at-most", &pin_text]);
    let pinned_producer = issue(
        "w23-pinned-producer",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let march_only = issue(
        "w23-march-only",
        &["read", "produce"],
        &["--period", "FY2026-P03"],
    );
    let through_march = issue(
        "w23-through-march",
        &["read"],
        &["--effective-through", "2026-03-31"],
    );
    let cash_only = issue("w23-cash-only", &["read"], &["--account", "1110"]);
    let readonly_whole = issue("w23-readonly-whole", &["read"], &[]);
    assert!(head() > pin);

    // 1. Positive proofs at `--as-known-at <pin>` with a `known_at_most`-pinned token:
    //    every response matches the owner and pins `coordinate.known_at` to `pin`, never HEAD.
    let roles = ok(
        &f.book,
        &[
            "--token",
            &pinned,
            "chart",
            "roles",
            "--as-known-at",
            &pin_text,
        ],
    );
    assert_eq!(roles.len(), 1);
    assert_eq!(
        int_field(roles[0].get("coordinate").unwrap(), "known_at"),
        pin,
        "chart roles must stamp the pinned prefix, not HEAD"
    );
    assert_eq!(
        data(&roles[0]),
        data(&ok(&f.book, &["chart", "roles", "--as-known-at", &pin_text])[0])
    );

    let rules = ok(
        &f.book,
        &[
            "--token",
            &pinned,
            "rule",
            "list",
            "--as-known-at",
            &pin_text,
        ],
    );
    assert_eq!(rules.len(), 1);
    assert_eq!(
        int_field(rules[0].get("coordinate").unwrap(), "known_at"),
        pin
    );
    assert_eq!(
        data(&rules[0]),
        data(&ok(&f.book, &["rule", "list", "--as-known-at", &pin_text])[0])
    );

    // Even when `rule show` exits 2 for a missing digest at an admitted prefix,
    // its envelope coordinate must keep `pin` rather than leaking HEAD.
    let (exit, missing_rule, _) = run(
        &f.book,
        &[
            "--token",
            &pinned,
            "rule",
            "show",
            zero_digest,
            "--as-known-at",
            &pin_text,
        ],
    );
    assert_eq!(exit, 2, "{missing_rule:?}");
    assert_eq!(missing_rule.len(), 1);
    assert_eq!(
        int_field(missing_rule[0].get("coordinate").unwrap(), "known_at"),
        pin
    );

    let reg_args = [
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
        pin_text.as_str(),
    ];
    let expected_reg = ok(&f.book, &reg_args);
    let mut scoped_reg = vec!["--token", pinned.as_str()];
    scoped_reg.extend_from_slice(&reg_args);
    let actual_reg = ok(&f.book, &scoped_reg);
    assert_eq!(actual_reg.len(), 2, "{actual_reg:?}");
    for (actual, expected) in actual_reg.iter().zip(expected_reg.iter()) {
        assert_eq!(
            int_field(actual.get("coordinate").unwrap(), "known_at"),
            pin
        );
        assert_eq!(data(actual), data(expected));
    }

    let feed_args = [
        "subledger",
        "reconcile-feed",
        "payroll",
        "--control",
        "1110",
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        pin_text.as_str(),
    ];
    let expected_feed = ok(&f.book, &feed_args);
    let mut scoped_feed = vec!["--token", pinned.as_str()];
    scoped_feed.extend_from_slice(&feed_args);
    let actual_feed = ok(&f.book, &scoped_feed);
    assert_eq!(actual_feed.len(), 1);
    assert_eq!(
        int_field(actual_feed[0].get("coordinate").unwrap(), "known_at"),
        pin
    );
    assert_eq!(data(&actual_feed[0]), data(&expected_feed[0]));

    // 2. Negative pre-stamp + zero-AccessEvent proofs across all six surfaces:
    //    requesting HEAD or past-pin, or presenting period/effective/account caveats,
    //    must refuse BEFORE `open_admitted` stamps book/HEAD or records an AccessEvent.
    let settled = head();
    let commands: Vec<Vec<&str>> = vec![
        vec!["chart", "roles"],
        vec!["rule", "list"],
        vec!["rule", "show", zero_digest],
        vec![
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
        ],
        vec![
            "subledger",
            "reconcile-feed",
            "payroll",
            "--control",
            "1110",
            "--as-of",
            "2026-03-31",
        ],
        vec!["subledger", "verify-feed", march_vid.as_str()],
    ];

    for cmd in &commands {
        for suffix in [
            vec![],
            vec!["--as-known-at", "HEAD"],
            vec!["--as-known-at", past_pin.as_str()],
        ] {
            let mut argv = vec!["--token", pinned.as_str()];
            argv.extend_from_slice(cmd);
            argv.extend_from_slice(&suffix);
            refused_unstamped(&argv, "`known_at`");
        }
        let mut period_argv = vec!["--token", march_only.as_str()];
        period_argv.extend_from_slice(cmd);
        refused_unstamped(&period_argv, "`periods`");
        let mut accounts_argv = vec!["--token", cash_only.as_str()];
        accounts_argv.extend_from_slice(cmd);
        refused_unstamped(&accounts_argv, "`accounts`");
        if cmd[0] != "statement" {
            let mut effective_argv = vec!["--token", through_march.as_str()];
            effective_argv.extend_from_slice(cmd);
            refused_unstamped(&effective_argv, "`effective`");
        }
    }
    refused_unstamped(
        &[
            "--token",
            through_march.as_str(),
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            "RC",
            "--quarter",
            "2026Q1",
            "--for",
            "FY2026-P04",
        ],
        "`effective`",
    );
    assert_eq!(
        head(),
        settled,
        "pre-stamp scope refusals must publish no AccessEvent"
    );

    // 3. Certification retention guards: missing `produce` and `known_at`-pinned
    //    producers must refuse pre-stamp, publish no AccessEvent, and never write
    //    `--certificate-out` files to disk.
    let cert_cases: Vec<(&str, &str, Vec<&str>, &str, &str)> = vec![
        (
            "readonly regulatory",
            readonly_whole.as_str(),
            vec![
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
                "--certify",
                "--certificate-out",
                "denied-readonly-rc.bin",
            ],
            "denied-readonly-rc.bin",
            "produce",
        ),
        (
            "readonly reconcile-feed",
            readonly_whole.as_str(),
            vec![
                "subledger",
                "reconcile-feed",
                "payroll",
                "--control",
                "1110",
                "--as-of",
                "2026-03-31",
                "--certify",
                "--certificate-out",
                "denied-readonly-feed.bin",
            ],
            "denied-readonly-feed.bin",
            "produce",
        ),
        (
            "pinned producer regulatory",
            pinned_producer.as_str(),
            vec![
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
                pin_text.as_str(),
                "--certify",
                "--certificate-out",
                "denied-pinned-rc.bin",
            ],
            "denied-pinned-rc.bin",
            "`known_at`",
        ),
        (
            "pinned producer reconcile-feed",
            pinned_producer.as_str(),
            vec![
                "subledger",
                "reconcile-feed",
                "payroll",
                "--control",
                "1110",
                "--as-of",
                "2026-03-31",
                "--as-known-at",
                pin_text.as_str(),
                "--certify",
                "--certificate-out",
                "denied-pinned-feed.bin",
            ],
            "denied-pinned-feed.bin",
            "`known_at`",
        ),
    ];
    for (label, token, cmd, out_name, expected_msg) in &cert_cases {
        let mut argv = vec!["--token", *token];
        argv.extend_from_slice(cmd);
        refused_unstamped(&argv, expected_msg);
        assert!(
            !f.dir.join(out_name).exists(),
            "{label}: refused certification must not create {out_name}"
        );
    }
    assert_eq!(
        head(),
        settled,
        "refused certifications must publish no AccessEvent"
    );

    // Native `retain_report_certificate` (exercised via `tb --certify`) must also
    // check whole-book retention authority before creating `--certificate-out`.
    let tb_out = "denied-pinned-tb.bin";
    let (exit, events, stderr) = run_in(&[
        "--token",
        &pinned_producer,
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &pin_text,
        "--certify",
        "--certificate-out",
        tb_out,
    ]);
    assert_eq!(exit, 7, "{events:?}\n{stderr}");
    assert_eq!(text(data(&events[0]), "refusal_id"), "FA-REF-011");
    assert!(text(data(&events[0]), "message").contains("`known_at`"));
    assert!(
        !f.dir.join(tb_out).exists(),
        "retain_report_certificate must not write --certificate-out when retention is refused"
    );
}

/// A bank whose chart is the us-bank-call-report template as it was before
/// version 3 added account 1690, with 1,000.00 of capital, 5,000.00 of
/// deposits and 700.00 of premises bought from cash.
fn older_bank_book() -> (PathBuf, PathBuf) {
    let dir = temporary();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Older chart bank"]);
    let template = include_str!("../../../templates/charts/us-bank-call-report.json");
    let older: Vec<&str> = template
        .lines()
        .filter(|line| !line.contains(r#""code": "1690""#))
        .collect();
    assert_eq!(older.len() + 1, template.lines().count());
    let chart = dir.join("chart-v2.json");
    std::fs::write(&chart, older.join("\n")).unwrap();
    ok(&book, &["chart", "import", chart.to_str().unwrap()]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);
    let source = dir.join("source.txt");
    std::fs::write(&source, b"Opening entries of a bank on the older chart").unwrap();
    let doc = ok(
        &book,
        &[
            "document",
            "add",
            source.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&doc[0]), "oid").to_string();
    for (key, debit, credit, amount) in [
        ("capital", "1110", "3200", "1000.00 USD"),
        ("deposits", "1120", "2120", "5000.00 USD"),
        ("premises", "1600", "1110", "700.00 USD"),
    ] {
        let path = dir.join(format!("{key}.json"));
        std::fs::write(&path, format!(r#"{{"idempotency_key":"{key}","effective_date":"2026-01-05","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]}}"#)).unwrap();
        ok(
            &book,
            &[
                "post",
                "--intent",
                path.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
    }
    (dir, book)
}

const OLDER_BANK_RC: [&str; 9] = [
    "statement",
    "regulatory",
    "--form",
    "041",
    "--schedule",
    "RC",
    "--quarter",
    "2026Q1",
    "--for",
];

/// fa-r8zg.36: the Call Report lists its accounts by code. A book whose
/// chart predates account 1690 lacks one of them, and still gets its report.
#[test]
fn a_book_on_the_older_bank_chart_still_produces_its_call_report() {
    let (_dir, book) = older_bank_book();
    let rc = ok(&book, &[&OLDER_BANK_RC[..], &["FY2026-P01"]].concat());
    for (code, amount) in [
        ("RCON0081", "300.00 USD"),
        ("RCON0071", "5000.00 USD"),
        ("RCON2145", "700.00 USD"),
        ("RCON2170", "6000.00 USD"),
        ("RCON3300", "6000.00 USD"),
        ("rc_balance_check", "0.00 USD"),
    ] {
        assert_eq!(
            line(data(&rc[0]), code, "USD"),
            [Json::Str(amount.into())],
            "{code}"
        );
    }
}

/// fa-r8zg.36: a certificate carries the layout it was issued under. One
/// issued under the Call Report's first layout, which chose accounts by code
/// prefix, replays to the same figures now that new reports use the second.
#[test]
fn certificates_under_the_old_layouts_still_replay() {
    let (dir, book) = older_bank_book();
    let current = ok(&book, &[&OLDER_BANK_RC[..], &["FY2026-P01"]].concat());

    let certificate = {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        let store = fa::Book::open_dir(&book, keys, fa::Entropy::production()).unwrap();
        let reader =
            fa_policy::Capability::embedded(fa_model::principal_vid("operator"), &["read"])
                .unwrap();
        let schedule = fa::RegulatoryScheduleDefinition::ffiec_041_schedule_rc_2026q1();
        assert_eq!(schedule.statement_definition.version, 1);
        assert!(schedule.statement_definition.has_code_prefix());
        store
            .certify_report(
                &reader,
                fa::ReportSelection::RegulatorySchedule(Box::new(fa::RegulatorySelection {
                    schedule,
                    periods: vec!["FY2026-P01".into()],
                    comparative: vec![],
                })),
                None,
            )
            .unwrap()
            .unwrap()
            .certificate
    };
    let path = dir.join("rc-v1.cert");
    std::fs::write(&path, certificate.canonical_bytes().unwrap()).unwrap();

    let replayed = ok(&book, &["replay", path.to_str().unwrap()]);
    let figures = |event: &Json| -> Vec<(String, Vec<Json>)> {
        array(data(event), "lines")
            .iter()
            .map(|row| {
                (
                    text(row, "code").to_string(),
                    array(row, "amounts").to_vec(),
                )
            })
            .collect()
    };
    assert_eq!(
        figures(&replayed[0]),
        figures(&current[0]),
        "both layouts put these accounts on the same lines"
    );
    let version = |event: &Json| data(event).get("definition_version").cloned();
    assert_eq!(version(&replayed[0]), Some(Json::Int(1)));
    assert_eq!(version(&current[0]), Some(Json::Int(2)));
}

impl Fixture {
    /// A bank's book: the call report maps the template's accounts by code.
    fn bank() -> Self {
        let dir = temporary();
        let book = dir.join("book");
        ok(&book, &["book", "create", "--name", "Scoped bank"]);
        ok(
            &book,
            &["chart", "import", "--template", "us-bank-call-report"],
        );
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        for period in ["FY2026-P03", "FY2026-P04"] {
            ok(&book, &["period", "open", period]);
        }
        let source = dir.join("source.txt");
        std::fs::write(&source, b"Loan interest received in March and April").unwrap();
        let doc = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        Self {
            dir,
            book,
            evidence: text(data(&doc[0]), "oid").into(),
        }
    }

    /// A dollar book over fiscal years 2025 and 2026 with hand-checkable
    /// activity. 2025: sales 500.00 + 80.55, rent 120.00 + 60.50. 2026: sales
    /// 300.00 + 45.45, rent 99.99.
    fn two_years() -> Self {
        let dir = temporary();
        let book = dir.join("book");
        ok(
            &book,
            &[
                "book",
                "create",
                "--name",
                "Two years",
                "--opening-date",
                "2025-01-01",
            ],
        );
        let chart = dir.join("chart.json");
        std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        for year in ["2025", "2026"] {
            ok(&book, &["period", "create", "--fiscal-year", year]);
        }
        for period in [
            "FY2025-P03",
            "FY2025-P10",
            "FY2025-P12",
            "FY2025-CLOSE",
            "FY2026-P01",
            "FY2026-P06",
        ] {
            ok(&book, &["period", "open", period]);
        }
        let source = dir.join("source.txt");
        std::fs::write(&source, b"Two years of sales and rent").unwrap();
        let doc = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let fixture = Self {
            dir,
            book,
            evidence: text(data(&doc[0]), "oid").into(),
        };
        for (key, day, debit, credit, amount) in [
            ("sale-1", "2025-03-10", "1000", "4000", "500.00 USD"),
            ("rent-1", "2025-03-12", "6000", "1000", "120.00 USD"),
            ("sale-2", "2025-12-20", "1000", "4000", "80.55 USD"),
            ("rent-2", "2025-12-31", "6000", "1000", "60.50 USD"),
            ("sale-3", "2026-01-15", "1000", "4000", "300.00 USD"),
            ("sale-4", "2026-06-15", "1000", "4000", "45.45 USD"),
            ("rent-3", "2026-06-30", "6000", "1000", "99.99 USD"),
        ] {
            fixture.post(key, day, debit, credit, amount);
        }
        fixture
    }

    fn close_2025(&self) {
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
                "2025-01-01",
                "--key",
                "routes",
            ],
        );
        // An invoice is no evidence for a close; the closing memo is.
        let memo = self.dir.join("close-2025.txt");
        std::fs::write(&memo, b"Close of fiscal year 2025").unwrap();
        let memo = ok(
            &self.book,
            &[
                "document",
                "add",
                memo.to_str().unwrap(),
                "--kind",
                "Memo",
                "--grade",
                "HumanUpload",
            ],
        );
        ok(
            &self.book,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2025",
                "--period",
                "FY2025-CLOSE",
                "--key",
                "close-2025",
                "--evidence",
                text(data(&memo[0]), "oid"),
                "--yes",
            ],
        );
    }

    fn income(&self, extra: &[&str]) -> Vec<Json> {
        let mut args = vec!["statement", "income-statement"];
        args.extend_from_slice(extra);
        ok(&self.book, &args)
    }

    /// Issue the retained certificate `oid` under `period` to `audience`.
    fn issue(&self, oid: &str, period: &str, audience: &str) {
        let planned = ok(
            &self.book,
            &[
                "statement",
                "issue",
                "--certificate",
                oid,
                "--for",
                period,
                "--issued-to",
                audience,
                "--dry-run",
            ],
        );
        let plan = self.dir.join(format!("issue-{period}-{audience}.plan"));
        std::fs::write(&plan, text(data(&planned[0]), "bytes")).unwrap();
        let approval = self.approve(text(data(&planned[0]), "proposal_digest"));
        ok(
            &self.book,
            &[
                "statement",
                "issue",
                "--plan",
                plan.to_str().unwrap(),
                "--approval",
                &approval,
            ],
        );
    }

    fn close_period(&self, period: &str) {
        for step in ["soft-close", "close"] {
            ok(
                &self.book,
                &["period", step, period, "--reason", "Scheduled", "--yes"],
            );
        }
    }

    fn approve(&self, proposal: &str) -> String {
        let approval = ok(
            &self.book,
            &[
                "approve",
                "--proposal",
                proposal,
                "--as",
                "controller",
                "--sign-key",
                &signing_key(&self.book, "controller"),
            ],
        );
        text(data(&approval[0]), "approval_vid").into()
    }

    /// The refusal of an income statement: `(id, message, fix)`.
    fn refused(&self, extra: &[&str]) -> (String, String, String) {
        let mut args = vec!["statement", "income-statement"];
        args.extend_from_slice(extra);
        let (exit, events, stderr) = run(&self.book, &args);
        assert_eq!(exit, 3, "{args:?}\n{events:?}\n{stderr}");
        let error = data(&events[0]);
        (
            text(error, "refusal_id").into(),
            text(error, "message").into(),
            text(error, "fix").into(),
        )
    }
}

fn usd(amounts: &[&str]) -> Vec<Json> {
    amounts
        .iter()
        .map(|amount| Json::Str(format!("{amount} USD")))
        .collect()
}

#[test]
fn annual_income_statement_with_comparative_ties_to_hand_totals() {
    let fixture = Fixture::two_years();
    fixture.close_2025();
    let printed = fixture.income(&["--for", "FY2026", "--compare", "FY2025", "--certify"]);
    let report = data(&printed[0]);
    assert_eq!(
        line(report, "revenue", "USD"),
        usd(&["345.45", "580.55"]),
        "300.00 + 45.45 and 500.00 + 80.55"
    );
    assert_eq!(
        line(report, "expense", "USD"),
        usd(&["99.99", "180.50"]),
        "99.99 and 120.00 + 60.50"
    );
    assert_eq!(
        line(report, "net_income", "USD"),
        usd(&["245.46", "400.05"])
    );
    let columns = array(report, "columns");
    assert_eq!(columns.len(), 2);
    for (column, year) in columns.iter().zip(["2026", "2025"]) {
        assert_eq!(text(column, "mode"), "activity");
        assert_eq!(text(column, "effective_from"), format!("{year}-01-01"));
        assert_eq!(text(column, "effective_through"), format!("{year}-12-31"));
        // Twelve months and the audit adjustment period.
        assert_eq!(array(column, "periods").len(), 13, "{column:?}");
    }

    // The certificate pins both years: a later posting changes the statement
    // and never the replay.
    let oid = format!("C:{}", text(data(&printed[1]), "oid"));
    fixture.post("sale-5", "2026-06-20", "1000", "4000", "10.00 USD");
    assert_eq!(ok(&fixture.book, &["replay", &oid])[0], printed[0]);
    let now = fixture.income(&["--for", "FY2026", "--compare", "FY2025"]);
    assert_eq!(
        line(data(&now[0]), "net_income", "USD"),
        usd(&["255.46", "400.05"])
    );
}

#[test]
fn annual_income_statement_is_unchanged_by_the_year_end_close() {
    let fixture = Fixture::two_years();
    let stock = |fixture: &Fixture| {
        ok(
            &fixture.book,
            &["statement", "balance-sheet", "--for", "FY2025-CLOSE"],
        )
        .remove(0)
    };
    let before = fixture.income(&["--for", "FY2025"]);
    let open = stock(&fixture);
    assert_eq!(line(data(&open), "equity", "USD"), usd(&["0.00"]));
    fixture.close_2025();
    let after = fixture.income(&["--for", "FY2025"]);
    assert_eq!(
        data(&before[0]).get("lines"),
        data(&after[0]).get("lines"),
        "a Closing entry is not activity of the year"
    );
    assert_eq!(line(data(&after[0]), "net_income", "USD"), usd(&["400.05"]));

    // The balance sheet does include it: income is retained earnings now.
    let closed = stock(&fixture);
    assert_eq!(line(data(&closed), "equity", "USD"), usd(&["400.05"]));
    assert_eq!(
        line(data(&closed), "unclosed_earnings", "USD"),
        usd(&["0.00"])
    );
    assert_eq!(line(data(&closed), "balance_check", "USD"), usd(&["0.00"]));
    assert_eq!(
        line(data(&closed), "total_equity", "USD"),
        line(data(&open), "total_equity", "USD")
    );

    // The statement of changes in equity takes the year as well.
    let equity = |selector: &[&str]| {
        let args = [&["statement", "equity-roll-forward"][..], selector].concat();
        ok(&fixture.book, &args).remove(0)
    };
    assert_eq!(
        equity(&["--for", "FY2025"]),
        equity(&["--from", "2025-01-01", "--to", "2025-12-31"])
    );
}

#[test]
fn a_dollar_only_book_prints_only_dollars() {
    let fixture = Fixture::two_years();
    let printed = fixture.income(&["--for", "FY2026"]);
    let report = data(&printed[0]);
    assert!(
        array(report, "lines")
            .iter()
            .all(|row| text(row, "unit") == "USD"),
        "{report:?}"
    );
    // What was left out is said, not dropped in silence.
    let units: Vec<&str> = array(report, "units_shown")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(units, ["USD"]);
    let Some(Json::Int(omitted)) = report.get("units_omitted") else {
        panic!("the units left out are counted: {report:?}");
    };
    assert!(*omitted > 0, "{report:?}");

    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&fixture.book)
        .args(["statement", "income-statement", "--for", "FY2026"])
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let human = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert!(output.status.success(), "{human}");
    assert!(human.contains("245.46 USD"), "{human}");
    assert!(!human.contains("EUR") && !human.contains("JPY"), "{human}");
    assert!(
        human.contains(&format!("Omitted {omitted} registered unit(s)")),
        "{human}"
    );
}

#[test]
fn a_quarter_the_calendar_does_not_have_is_refused_with_the_range_to_use() {
    // Thirteen four-week periods do not divide into quarters.
    let dir = temporary();
    let book = dir.join("book");
    let first = fa_time::DateDay::parse("2026-01-04").unwrap();
    let spans: Vec<String> = (0..13)
        .map(|n| {
            let start = first.add_days(28 * n).unwrap();
            let end = start.add_days(27).unwrap();
            format!(
                r#"{{"start":"{}","end":"{}"}}"#,
                start.render(),
                end.render()
            )
        })
        .collect();
    let periods = dir.join("periods.json");
    std::fs::write(
        &periods,
        format!(
            r#"{{"years":[{{"fiscal_year":2026,"periods":[{}]}}]}}"#,
            spans.join(",")
        ),
    )
    .unwrap();
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Thirteen",
            "--calendar",
            "custom",
            "--periods",
            periods.to_str().unwrap(),
        ],
    );
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#).unwrap();
    ok(&book, &["chart", "import", chart.to_str().unwrap()]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    let fixture = Fixture {
        dir,
        book,
        evidence: String::new(),
    };
    let (id, message, fix) = fixture.refused(&["--for", "FY2026-Q1"]);
    assert_eq!(id, "FA-REF-152");
    assert!(message.contains("FY2026-Q1"), "{message}");
    let range = "FY2026-P01..FY2026-P03";
    assert!(fix.contains(&format!("--for {range}")), "{fix}");
    // The suggestion works as printed.
    let printed = fixture.income(&["--for", range]);
    let column = &array(data(&printed[0]), "columns")[0];
    assert_eq!(text(column, "effective_from"), "2026-01-04");
    assert_eq!(text(column, "effective_through"), "2026-03-28");
}

/// Plan §7.4 for a range (`fa-r8zg.35`): what left the entity as December is
/// not what left it as the fourth quarter.
#[test]
fn a_quarter_as_originally_reported_is_never_read_from_one_month() {
    let fixture = Fixture::two_years();
    let certified = |period: &str| {
        let events = fixture.income(&["--for", period, "--certify"]);
        text(data(&events[1]), "oid").to_string()
    };
    fn view<'a>(flags: &[&'a str]) -> Vec<&'a str> {
        [&["--for", "FY2025-Q4"][..], flags].concat()
    }

    let december = certified("FY2025-P12");
    fixture.issue(&december, "FY2025-P12", "board");
    let (id, message, _) = fixture.refused(&view(&["--as-originally-reported"]));
    assert_eq!(id, "FA-REF-161");
    assert!(
        message.contains("FY2025-Q4") && message.contains("FY2025-P12"),
        "{message}"
    );
    let (id, message, _) = fixture.refused(&view(&["--as-issued-to", "board"]));
    assert_eq!(id, "FA-REF-173");
    assert!(message.contains("FY2025-Q4"), "{message}");
    let (id, _, _) = fixture.refused(&view(&["--as-reported-in", &december]));
    assert_eq!(id, "FA-REF-174");

    // Issue the quarter itself, then post into it.
    let issued = certified("FY2025-Q4");
    fixture.issue(&issued, "FY2025-P12", "lender");
    fixture.post("late-sale", "2025-12-29", "1000", "4000", "10.00 USD");
    let net =
        |flags: &[&str]| line(data(&fixture.income(&view(flags))[0]), "net_income", "USD").to_vec();
    assert_eq!(net(&[]), usd(&["30.05"]), "80.55 + 10.00 - 60.50");
    for flags in [
        &["--as-originally-reported"][..],
        &["--as-issued-to", "lender"],
        &["--as-reported-in", &issued],
    ] {
        assert_eq!(net(flags), usd(&["20.05"]), "{flags:?}");
    }
    let (id, _, _) = fixture.refused(&view(&["--as-issued-to", "board"]));
    assert_eq!(id, "FA-REF-173");
}

/// Without an issuance the first Lock of the last period fixes the range.
#[test]
fn a_quarter_never_issued_is_read_at_the_lock_of_its_last_period() {
    let fixture = Fixture::two_years();
    fixture.close_period("FY2025-P12");
    let plan = fixture.dir.join("lock.plan");
    let planned = ok(
        &fixture.book,
        &[
            "period",
            "lock",
            "FY2025-P12",
            "--reason",
            "Scheduled",
            "--plan-out",
            plan.to_str().unwrap(),
        ],
    );
    let approval = fixture.approve(text(data(&planned[0]), "proposal_digest"));
    ok(
        &fixture.book,
        &[
            "period",
            "lock",
            "FY2025-P12",
            "--plan",
            plan.to_str().unwrap(),
            "--approval",
            &approval,
        ],
    );
    // October is still open, so the quarter can move after the lock.
    fixture.post("october", "2025-10-05", "1000", "4000", "7.00 USD");
    let net = |flags: &[&str]| {
        let args = [&["--for", "FY2025-Q4"][..], flags].concat();
        line(data(&fixture.income(&args)[0]), "net_income", "USD").to_vec()
    };
    assert_eq!(net(&[]), usd(&["27.05"]));
    assert_eq!(net(&["--as-originally-reported"]), usd(&["20.05"]));
}

/// A range may hold periods that are still open; the report names them as of
/// its own coordinate, so closing one later never changes a replay.
#[test]
fn a_range_names_the_periods_that_were_not_closed_when_it_was_read() {
    let fixture = Fixture::two_years();
    let quarter = ["--for", "FY2025-Q4"];
    let open = |event: &Json| {
        array(data(event), "incomplete_periods")
            .iter()
            .map(|code| code.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let certified = fixture.income(&[&quarter[..], &["--certify"]].concat());
    assert_eq!(
        open(&certified[0]),
        ["FY2025-P10", "FY2025-P11", "FY2025-P12"]
    );
    fixture.close_period("FY2025-P12");
    assert_eq!(
        open(&fixture.income(&quarter)[0]),
        ["FY2025-P10", "FY2025-P11"]
    );
    let oid = format!("C:{}", text(data(&certified[1]), "oid"));
    assert_eq!(ok(&fixture.book, &["replay", &oid])[0], certified[0]);

    // One period is one period: its state is `fa period list`'s to tell.
    let month = fixture.income(&["--for", "FY2025-P11"]);
    assert_eq!(data(&month[0]).get("incomplete_periods"), Some(&Json::Null));
}

/// `key` in the last event's data, as `cli_support::doc` reads a command.
fn last_text<'a>(events: &'a [Json], key: &str) -> &'a str {
    text(data(events.last().expect("an event")), key)
}

/// The first string under `key` anywhere in the events, in printed order, as
/// `cli_support::field` finds it in the text.
fn first_text<'a>(events: &'a [Json], key: &str) -> &'a str {
    fn find<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
        match value {
            Json::Obj(fields) => fields.iter().find_map(|(name, inner)| {
                if name == key {
                    inner.as_str()
                } else {
                    find(inner, key)
                }
            }),
            Json::Arr(items) => items.iter().find_map(|inner| find(inner, key)),
            _ => None,
        }
    }
    events
        .iter()
        .find_map(|event| find(event, key))
        .unwrap_or_else(|| panic!("{key}: {events:?}"))
}

/// Every row of `unit` on a statement comparison starts at zero: the unit was
/// registered after the earlier frontier, so it held nothing there.
fn registered_later(report: &Json, unit: &str) {
    let rows: Vec<_> = array(report, "lines")
        .iter()
        .filter(|row| text(row, "unit") == unit)
        .collect();
    assert!(!rows.is_empty(), "no {unit} rows: {report:?}");
    for row in rows {
        for amount in array(row, "before") {
            let figure = amount.as_str().and_then(|a| a.split(' ').next());
            assert!(
                figure.is_some_and(|f| f.chars().all(|c| c == '0' || c == '.')),
                "{unit} before {amount:?}: {row:?}"
            );
        }
    }
}

/// fa-caud: the certified comparison or trace `oid` verifies offline from its
/// bundle alone, through the fa-verify command and its library. `registered`
/// units were registered between its sources, so the bundle carries the
/// earlier units documents and the earlier statement lists exactly that many
/// units fewer. Answers the comparison fa-verify recomputed. Needs a witnessed
/// checkpoint.
fn verified_offline(
    fixture: &Fixture,
    mode: &str,
    oid: &str,
    registered: usize,
) -> fa_verify::report::VerifiedStatementDiff {
    let bundle = fixture.dir.join(format!("{mode}-{oid}.fab"));
    let receipt = fixture.dir.join(format!("{mode}-{oid}.receipt"));
    let produced = ok(
        &fixture.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &format!("C:{oid}"),
            "--out",
            bundle.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
        ],
    );
    let produced = custom::event(&produced, "bundle_produced");
    let key = text(produced, "checkpoint_public_key");
    // The digest the recipient pins, as the producer's verify command names it.
    let verify = text(produced, "verify");
    let expected = verify
        .split_once("--expect ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("{mode}: no --expect in {verify}"));
    let argv = [
        "report",
        bundle.to_str().unwrap(),
        "--key",
        key,
        "--receipt",
        receipt.to_str().unwrap(),
        "--expect",
        expected,
        "--json",
    ]
    .map(str::to_string);
    let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
    assert_eq!(
        offline.exit, 0,
        "{mode}: {}{}",
        offline.stdout, offline.stderr
    );
    let verified = fa_verify::report::verify_report_expected(
        &std::fs::read(&bundle).unwrap(),
        &[unhex(key).try_into().unwrap()],
        None,
        Some(&std::fs::read(&receipt).unwrap()),
        Some(&unhex(expected).try_into().unwrap()),
    )
    .unwrap_or_else(|error| panic!("{mode}: {error:?}"));
    let comparison = match mode {
        "diff" => verified.statement_diff.unwrap(),
        _ => verified.statement_trace.unwrap().summary,
    };
    assert_eq!(
        comparison.before.units.len() + registered,
        comparison.after.units.len(),
        "{mode}"
    );
    comparison
}

/// The bundle `verified_offline` produced for `mode` and `oid`, and its minor
/// version: the u16 after the length-framed format and the major.
fn produced_bundle(fixture: &Fixture, mode: &str, oid: &str) -> (Vec<u8>, u16) {
    let bundle = std::fs::read(fixture.dir.join(format!("{mode}-{oid}.fab"))).unwrap();
    let format = u32::from_le_bytes(bundle[..4].try_into().unwrap()) as usize;
    let minor = u16::from_le_bytes(bundle[4 + format + 2..4 + format + 4].try_into().unwrap());
    (bundle, minor)
}

/// fa-caud: registering a unit between two frontiers used to stop every
/// comparison across it (FA-REF-152 "statement comparison changes more than
/// the recorded frontier"). The certified diff and trace now cross it, with
/// the new unit's earlier amounts zero, and so do the comparisons a
/// restatement case discloses between the first issuance and its Post.
#[test]
fn a_trace_and_a_restatement_disclosure_cross_the_registration_of_a_unit() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let known_at = |events: &[Json]| data(&events[0]).get("known_at").unwrap().render();
    let approve = |digest: &str, who: &str| -> String {
        let approved = ok(
            book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(book, who),
            ],
        );
        last_text(&approved, "approval_vid").to_string()
    };

    // A March entry the case corrects later.
    let supplies = fixture.dir.join("mar-supplies.json");
    std::fs::write(&supplies, r#"{"idempotency_key":"mar-supplies","effective_date":"2026-03-12","legs":[{"side":"debit","account":"6000","amount":"40.00 USD"},{"side":"credit","account":"1000","amount":"40.00 USD"}]}"#).unwrap();
    let posted = ok(
        book,
        &[
            "post",
            "--intent",
            supplies.to_str().unwrap(),
            "--evidence",
            &fixture.evidence,
        ],
    );
    let target = first_text(&posted, "vid").to_string();

    // March's income statement is certified and issued before XAU exists.
    let certified = ok(
        book,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    let before = known_at(&certified);
    let certificate = certified
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .map(|event| format!("C:{}", text(data(event), "oid")))
        .unwrap_or_else(|| panic!("{certified:?}"));
    let planned = ok(
        book,
        &[
            "statement",
            "issue",
            "--certificate",
            &certificate,
            "--for",
            "FY2026-P03",
            "--issued-to",
            "auditor",
            "--key",
            "march-issue",
            "--dry-run",
        ],
    );
    let plan = fixture.dir.join("march-issue.plan");
    std::fs::write(&plan, last_text(&planned, "bytes")).unwrap();
    let approval = approve(last_text(&planned, "proposal_digest"), "controller");
    ok(
        book,
        &[
            "statement",
            "issue",
            "--plan",
            plan.to_str().unwrap(),
            "--approval",
            &approval,
        ],
    );

    ok(
        book,
        &["unit", "add", "XAU", "--scale", "6", "--kind", "commodity"],
    );
    // The new unit carries real amounts on the later side, so its rows
    // compare something other than zero with zero.
    for (code, name, kind) in [("1500", "Gold", "Asset"), ("4500", "Gold sales", "Revenue")] {
        let account = fixture.dir.join(format!("{code}.json"));
        std::fs::write(
            &account,
            format!(r#"{{"code":"{code}","name":"{name}","type":"{kind}","unit":"XAU"}}"#),
        )
        .unwrap();
        ok(
            book,
            &[
                "chart",
                "open",
                account.to_str().unwrap(),
                "--opened",
                "2026-03-01",
            ],
        );
    }
    fixture.post(
        "after-unit-gold",
        "2026-03-13",
        "1500",
        "4500",
        "1.250000 XAU",
    );
    fixture.post("after-unit-sale", "2026-03-14", "1000", "4000", "17.00 USD");
    let after = known_at(&ok(
        book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    ));

    let mut certified = Vec::new();
    for mode in ["diff", "trace"] {
        let out = fixture.dir.join(format!("{mode}.cert"));
        let compared = ok(
            book,
            &[
                "statement",
                mode,
                "--definition",
                "income-statement",
                "--for",
                "FY2026-P03",
                "--before",
                &before,
                "--after",
                &after,
                "--certify",
                "--certificate-out",
                out.to_str().unwrap(),
            ],
        );
        assert_eq!(text(&compared[0], "event"), format!("statement_{mode}"));
        assert_eq!(compared.len(), 2, "{compared:?}");
        certified.push((mode, text(data(&compared[1]), "oid").to_string()));
        registered_later(data(&compared[0]), "XAU");
        let sales = array(data(&compared[0]), "lines")
            .iter()
            .find(|row| text(row, "code") == "revenue" && text(row, "unit") == "USD")
            .unwrap_or_else(|| panic!("{compared:?}"));
        assert_eq!(
            array(sales, "delta")[0].as_str(),
            Some("17.00 USD"),
            "{mode}: {sales:?}"
        );
        let gold = array(data(&compared[0]), "lines")
            .iter()
            .find(|row| text(row, "code") == "revenue" && text(row, "unit") == "XAU")
            .unwrap_or_else(|| panic!("{compared:?}"));
        assert_eq!(
            array(gold, "delta")[0].as_str(),
            Some("1.250000 XAU"),
            "{mode}: {gold:?}"
        );
    }

    // A recipient without the book verifies both across the registration
    // (fa-caud).
    ok(book, &["checkpoint", "create", "--grant", "witness"]);
    for (mode, oid) in &certified {
        let comparison = verified_offline(&fixture, mode, oid, 1);
        // XAU's rows start at zero (1.250000 XAU and 17.00 USD in the first
        // column).
        assert!(
            comparison.lines.iter().any(|line| {
                line.before.iter().all(|amount| *amount == 0)
                    && line.delta.first() == Some(&1_250_000)
            }),
            "{mode}: {:?}",
            comparison.lines
        );
        assert!(
            comparison
                .lines
                .iter()
                .any(|line| line.delta.first() == Some(&1_700)),
            "{mode}: {:?}",
            comparison.lines
        );
    }

    // The case corrects March after XAU was registered. Its disclosure
    // compares the first issuance of March with the book after the Post.
    ok(
        book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    ok(
        book,
        &[
            "case",
            "open",
            "--kind",
            "Revision",
            "--periods",
            "FY2026-P03",
            "--determined-on",
            "2026-04-02",
            "--authority",
            &fixture.evidence,
        ],
    );
    ok(book, &["scenario", "fork", "revised", "--as", "analyst"]);
    let revision = fixture.dir.join("revision.json");
    std::fs::write(&revision, format!(r#"{{"class":"Revision","revises":"{target}","reason":"WrongAmount","idempotency_key":"rev","legs":[{{"side":"debit","account":"6000","amount":"4.00 USD"}},{{"side":"credit","account":"1000","amount":"4.00 USD"}}]}}"#)).unwrap();
    ok(
        book,
        &[
            "scenario",
            "run",
            "revised",
            "--intent",
            revision.to_str().unwrap(),
            "--as",
            "analyst",
            "--grant",
            "restate",
        ],
    );
    let rehearsal = fixture.dir.join("rehearsal.cert");
    ok(
        book,
        &[
            "scenario",
            "diff",
            "revised",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            rehearsal.to_str().unwrap(),
        ],
    );
    ok(
        book,
        &[
            "case",
            "rehearse",
            "1",
            "--certificate",
            rehearsal.to_str().unwrap(),
        ],
    );
    let digest = last_text(&ok(book, &["case", "approve", "1", "--dry-run"]), "digest").to_string();
    let (controller, auditor) = (approve(&digest, "controller"), approve(&digest, "auditor"));
    ok(
        book,
        &[
            "case",
            "approve",
            "1",
            "--approval",
            &controller,
            "--approval",
            &auditor,
        ],
    );
    ok(book, &["case", "post", "1"]);

    let disclosed = ok(book, &["case", "diff", "1", "--statements"]);
    let bases: Vec<_> = disclosed
        .iter()
        .filter(|event| text(event, "event") == "case_statement_basis")
        .collect();
    assert!(!bases.is_empty(), "{disclosed:?}");
    assert!(
        bases
            .iter()
            .all(|basis| text(data(basis), "basis") == "first-issuance"),
        "{disclosed:?}"
    );
    let diffs: Vec<_> = disclosed
        .iter()
        .filter(|event| text(event, "event") == "statement_diff")
        .collect();
    assert_eq!(diffs.len(), bases.len(), "{disclosed:?}");
    let issued_at: i128 = before.parse().unwrap();
    for diff in &diffs {
        assert_eq!(
            data(diff).get("before_known_at"),
            Some(&Json::Int(issued_at)),
            "the first issuance is the earlier side: {diff:?}"
        );
        registered_later(data(diff), "XAU");
    }

    // The rendered restatement exhibit crosses it as well: the new unit gets
    // its own table, compared from zero, where it used to stop the render.
    let rendered = ok(
        book,
        &["case", "diff", "1", "--statements", "--render", "md"],
    );
    let markdown: Vec<&str> = rendered
        .iter()
        .filter(|event| text(event, "event") == "rendered")
        .map(|event| text(data(event), "markdown"))
        .collect();
    assert_eq!(markdown.len(), bases.len(), "{rendered:?}");
    for md in markdown {
        assert!(md.contains("XAU"), "{md}");
    }

    // Certified, each comparison replays from its certificate, and the case
    // is disclosed with them and closed: the disclosure the registration used
    // to make impossible.
    let certified = ok(book, &["case", "diff", "1", "--statements", "--certify"]);
    let certified: Vec<&Json> = certified
        .iter()
        .filter(|event| text(event, "event") == "statement_diff")
        .collect();
    assert_eq!(certified.len(), diffs.len(), "{certified:?}");
    let mut digests = Vec::new();
    for (line, plain) in certified.iter().zip(&diffs) {
        assert_eq!(data(line), data(plain), "certified as compared");
        let digest = text(line, "certificate").to_string();
        assert_eq!(digest.len(), 64, "{line:?}");
        let replayed = ok(book, &["replay", &format!("C:{digest}")]);
        let replayed: Vec<&Json> = replayed
            .iter()
            .filter(|event| text(event, "event") == "statement_diff")
            .collect();
        assert_eq!(replayed.len(), 1, "C:{digest}: {replayed:?}");
        assert_eq!(data(replayed[0]), data(line), "C:{digest} replays");
        digests.push(digest);
    }
    digests.sort();
    digests.dedup();
    let note = fixture.dir.join("note.txt");
    std::fs::write(&note, "Note 4: revision of the March 2026 supplies expense").unwrap();
    let added = ok(
        book,
        &[
            "document",
            "add",
            note.to_str().unwrap(),
            "--kind",
            "Disclosure",
            "--grade",
            "HumanUpload",
        ],
    );
    let note_oid = text(data(&added[0]), "oid").to_string();
    ok(
        book,
        &[
            "document", "attest", "review", &note_oid, "--as", "reviewer",
        ],
    );
    let mut disclose = vec!["case", "disclose", "1", "--document", &note_oid];
    for digest in &digests {
        disclose.extend(["--certificate", digest.as_str()]);
    }
    ok(book, &disclose);
    ok(book, &["case", "close", "1"]);
}

/// fa-caud: `fa unit version` journals a new unit (`EUR@v0` to `EUR@v1`), so
/// a statement diff or trace across it meets a unit the earlier side never
/// had. Like a unit registered in between, its earlier amounts are zero; it
/// used to be refused (FA-REF-152) as if a unit had been removed.
#[test]
fn a_diff_and_a_trace_cross_a_unit_version() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let known_at = |events: &[Json]| data(&events[0]).get("known_at").unwrap().render();
    // EUR is one of the book's embedded units (registries/units.toml).
    fixture.post("before-version", "2026-03-12", "6000", "1000", "40.00 USD");
    let before = known_at(&ok(
        book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    ));
    let versioned = ok(
        book,
        &[
            "unit",
            "version",
            "EUR",
            "--scale",
            "4",
            "--effective-from",
            "2026-04-01",
        ],
    );
    assert_eq!(text(&versioned[0], "event"), "unit_versioned");
    fixture.post("after-version", "2026-03-14", "1000", "4000", "17.00 USD");
    let after = known_at(&ok(
        book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    ));
    let mut certified = Vec::new();
    for mode in ["diff", "trace"] {
        let compared = ok(
            book,
            &[
                "statement",
                mode,
                "--definition",
                "income-statement",
                "--for",
                "FY2026-P03",
                "--before",
                &before,
                "--after",
                &after,
                "--certify",
            ],
        );
        assert_eq!(text(&compared[0], "event"), format!("statement_{mode}"));
        assert_eq!(compared.len(), 2, "{compared:?}");
        certified.push((mode, text(data(&compared[1]), "oid").to_string()));
        let report = data(&compared[0]);
        let euro: Vec<_> = array(report, "lines")
            .iter()
            .filter(|row| text(row, "unit").starts_with("EUR"))
            .collect();
        assert!(!euro.is_empty(), "{mode}: no EUR rows: {report:?}");
        for row in euro {
            for amount in array(row, "before") {
                let figure = amount.as_str().and_then(|a| a.split(' ').next());
                assert!(
                    figure.is_some_and(|f| f.chars().all(|c| c == '0' || c == '.')),
                    "{mode}: EUR before {amount:?}: {row:?}"
                );
            }
        }
        let sales = array(report, "lines")
            .iter()
            .find(|row| text(row, "code") == "revenue" && text(row, "unit") == "USD")
            .unwrap_or_else(|| panic!("{compared:?}"));
        assert_eq!(
            array(sales, "delta")[0].as_str(),
            Some("17.00 USD"),
            "{mode}: {sales:?}"
        );
    }
    // Offline, EUR@v1 is the one unit the earlier statement does not list.
    ok(book, &["checkpoint", "create", "--grant", "witness"]);
    for (mode, oid) in &certified {
        let comparison = verified_offline(&fixture, mode, oid, 1);
        assert!(
            comparison
                .lines
                .iter()
                .any(|line| line.delta.first() == Some(&1_700)),
            "{mode}: {:?}",
            comparison.lines
        );
    }
}

/// fa-caud: a trace across two unit registrations has sources under three
/// registry closures: before XAU, between XAU and XAG, and the report's own.
/// Its bundle sets minor bit 2 and carries one units document for each of the
/// two earlier closures, in source order, and a recipient without the book
/// verifies every publication, the gold sale's under the middle closure.
#[test]
fn a_trace_across_two_unit_registrations_carries_a_units_document_for_each() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let known_at = |events: &[Json]| data(&events[0]).get("known_at").unwrap().render();
    fixture.post("before-units", "2026-03-12", "6000", "1000", "40.00 USD");
    let before = known_at(&ok(
        book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    ));
    for (unit, scale, asset, sales, amount) in [
        ("XAU", "6", "1500", "4500", "1.250000 XAU"),
        ("XAG", "4", "1510", "4510", "2.5000 XAG"),
    ] {
        ok(
            book,
            &["unit", "add", unit, "--scale", scale, "--kind", "commodity"],
        );
        for (code, kind) in [(asset, "Asset"), (sales, "Revenue")] {
            let account = fixture.dir.join(format!("{code}.json"));
            std::fs::write(
                &account,
                format!(
                    r#"{{"code":"{code}","name":"{unit} {kind}","type":"{kind}","unit":"{unit}"}}"#
                ),
            )
            .unwrap();
            ok(
                book,
                &[
                    "chart",
                    "open",
                    account.to_str().unwrap(),
                    "--opened",
                    "2026-03-01",
                ],
            );
        }
        fixture.post(&format!("{unit}-sale"), "2026-03-13", asset, sales, amount);
    }
    let after = known_at(&ok(
        book,
        &["statement", "income-statement", "--for", "FY2026-P03"],
    ));
    let traced = ok(
        book,
        &[
            "statement",
            "trace",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            &before,
            "--after",
            &after,
            "--certify",
        ],
    );
    assert_eq!(text(&traced[0], "event"), "statement_trace");
    assert_eq!(traced.len(), 2, "{traced:?}");
    let report = data(&traced[0]);
    for unit in ["XAU", "XAG"] {
        registered_later(report, unit);
    }
    // The gold sale is published after XAU's registration and before XAG's,
    // so its source has neither the earliest closure nor the report's.
    let changes = |publication: &Json, unit: &str| {
        array(publication, "changes")
            .iter()
            .any(|row| text(row, "unit") == unit)
    };
    assert!(
        array(report, "publications")
            .iter()
            .any(|publication| changes(publication, "XAU") && !changes(publication, "XAG")),
        "{report:?}"
    );
    let oid = text(data(&traced[1]), "oid").to_string();

    ok(book, &["checkpoint", "create", "--grant", "witness"]);
    let summary = verified_offline(&fixture, "trace", &oid, 2);
    let (bundle, minor) = produced_bundle(&fixture, "trace", &oid);
    assert_eq!(minor & 2, 2, "minor {minor}");
    // Units documents (fa:registry-document:v1) with each unit's row: XAU's
    // in the middle closure's and the report's, XAG's in the report's only.
    // With the middle sources under the report's closure there would be one
    // XAU row, and with the earliest document alone none outside the report.
    let rows = |code: &str| {
        let mut field = 4u64.to_le_bytes().to_vec();
        field.extend_from_slice(b"code");
        field.push(1);
        field.extend_from_slice(&(code.len() as u64).to_le_bytes());
        field.extend_from_slice(code.as_bytes());
        bundle
            .windows(field.len())
            .filter(|bytes| *bytes == field.as_slice())
            .count()
    };
    assert_eq!((rows("XAU"), rows("XAG")), (2, 1));
    // Both units' rows start at zero: 1.250000 XAU and 2.5000 XAG of sales.
    for delta in [1_250_000, 25_000] {
        assert!(
            summary.lines.iter().any(|line| {
                line.before.iter().all(|amount| *amount == 0) && line.delta.first() == Some(&delta)
            }),
            "{delta}: {:?}",
            summary.lines
        );
    }
}

/// fa-caud: a functional comparison across the registration of a currency
/// verifies offline. A functional statement lists only its base unit, so the
/// two sources differ in their registry closure and not in their units: the
/// bundle still carries the earlier units document, and fa-verify checks the
/// earlier source against it on the functional path.
#[test]
fn a_functional_diff_across_a_registered_currency_verifies_offline() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let known_at = |events: &[Json]| data(&events[0]).get("known_at").unwrap().render();
    let statement = [
        "statement",
        "balance-sheet",
        "--functional",
        "--for",
        "FY2026-P03",
    ];
    fixture.post("before-sgd", "2026-03-12", "6000", "1000", "40.00 USD");
    let before = known_at(&ok(book, &statement));
    ok(
        book,
        &[
            "unit",
            "add",
            "SGD",
            "--scale",
            "2",
            "--kind",
            "currency",
            "--iso-code",
            "702",
        ],
    );
    fixture.post("after-sgd", "2026-03-14", "1000", "4000", "17.00 USD");
    let after = known_at(&ok(book, &statement));
    let compared = ok(
        book,
        &[
            "statement",
            "diff",
            "--functional",
            "--definition",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--before",
            &before,
            "--after",
            &after,
            "--certify",
        ],
    );
    assert_eq!(text(&compared[0], "event"), "statement_diff");
    assert_eq!(
        data(&compared[0]).get("functional"),
        Some(&Json::Bool(true))
    );
    assert_eq!(compared.len(), 2, "{compared:?}");
    let oid = text(data(&compared[1]), "oid").to_string();

    ok(book, &["checkpoint", "create", "--grant", "witness"]);
    let comparison = verified_offline(&fixture, "diff", &oid, 0);
    assert!(
        matches!(
            comparison.valuation,
            fa_verify::report::StatementDiffValuation::Functional { .. }
        ),
        "{:?}",
        comparison.valuation
    );
    let (_, minor) = produced_bundle(&fixture, "diff", &oid);
    assert_eq!(minor & 2, 2, "minor {minor}");
    // The 17.00 USD sale after the registration.
    assert!(
        comparison
            .lines
            .iter()
            .any(|line| line.delta.first() == Some(&1_700)),
        "{:?}",
        comparison.lines
    );
}
