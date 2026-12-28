//! Real-binary audit engagements (fa-zgn, plan §11.12): an engagement with
//! stated materiality parameters, proposed adjustments that never post, a
//! proposal booked by the committed entry that makes its correction, a
//! proposal passed with a registered reason, exact retries, and a refusal
//! for every planted negative, each journaling nothing.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("missing string {key}: {}", value.render()))
}

fn int(value: &Json, key: &str) -> i128 {
    match value.get(key) {
        Some(Json::Int(n)) => *n,
        _ => panic!("missing integer {key}: {}", value.render()),
    }
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("missing array {key}: {}", value.render()))
}

fn run(dir: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(dir)
        .args(["--book", "book"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // An auditor's secret never reaches output, whatever the command or its
    // outcome (fa-r8zg.54).
    for secret in [SECRET, OTHER_SECRET] {
        let secret = secret.trim();
        assert!(
            !stdout.to_ascii_lowercase().contains(secret)
                && !stderr.to_ascii_lowercase().contains(secret),
            "{args:?} printed a secret: {stdout}\n{stderr}"
        );
    }
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{args:?}: {stdout}\n{stderr}");
    let checked = fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0]);
    assert!(checked.is_ok(), "{args:?}: {checked:?}\n{stdout}\n{stderr}");
    (
        output.status.code().expect("exit code"),
        json::parse(lines[0]).expect("robot line"),
    )
}

struct Fixture {
    dir: PathBuf,
    evidence: String,
}

impl Fixture {
    /// A book with Cash, Accrued liabilities, Revenue and an Expenses
    /// summary with one leaf, March and April open, and one cited receipt.
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-engagement-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&dir) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                created => {
                    created.expect("create the fixture directory");
                    break dir;
                }
            }
        };
        let mut f = Self {
            dir,
            evidence: String::new(),
        };
        f.ok(&["book", "create", "--name", "Engagement Co"]);
        f.write(
            "chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"2100","name":"Accrued liabilities","type":"Liability","leaf":true,"unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"},{"code":"6","name":"Expenses","type":"Expense","leaf":false,"unit":"USD"},{"code":"6000","name":"Professional fees","type":"Expense","leaf":true,"unit":"USD","parent":"6"}]}"#,
        );
        f.ok(&["chart", "import", "chart.json"]);
        f.ok(&["period", "create", "--fiscal-year", "2026"]);
        f.ok(&["period", "open", "FY2026-P03"]);
        f.ok(&["period", "open", "FY2026-P04"]);
        f.write("receipt.txt", "Receipts for March");
        let document = f.ok(&[
            "document",
            "add",
            "receipt.txt",
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ]);
        f.evidence = text(data(&document), "oid").to_string();
        f
    }

    fn write(&self, name: &str, body: &str) {
        std::fs::write(self.dir.join(name), body).expect("write fixture file");
    }

    fn run(&self, args: &[&str]) -> (i32, Json) {
        run(&self.dir, args)
    }

    fn ok(&self, args: &[&str]) -> Json {
        let (status, output) = self.run(args);
        assert_eq!(status, 0, "{args:?}: {}", output.render());
        output
    }

    /// Refused with `exit` and `refusal_id`, and nothing journaled but the
    /// AccessEvent a read-only Human session's command records before it
    /// observes the book, refused or not (fa-7dw).
    fn refused(&self, args: &[&str], exit: i32, id: &str) -> Json {
        let before = self.head();
        let (status, output) = self.run(args);
        assert_eq!(status, exit, "{args:?}: {}", output.render());
        assert_eq!(text(data(&output), "refusal_id"), id, "{}", output.render());
        assert_eq!(
            self.head(),
            before + self.access_events_since(before),
            "{args:?} journaled nothing but its AccessEvent"
        );
        output
    }

    /// AccessEvents recorded after `since` (fa-7dw).
    fn access_events_since(&self, since: i128) -> i128 {
        int(
            data(&self.ok(&["access", "log", "--since", &since.to_string()])),
            "count",
        )
    }

    fn head(&self) -> i128 {
        int(
            self.ok(&["book", "info"])
                .get("coordinate")
                .expect("coordinate"),
            "known_at",
        )
    }

    /// Post a balanced two-leg entry; its vid.
    fn post(&self, key: &str, date: &str, debit: &str, credit: &str, amount: &str) -> String {
        let name = format!("{key}.json");
        self.write(
            &name,
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        let posted = self.ok(&["post", "--intent", &name, "--evidence", &self.evidence]);
        text(data(&posted), "vid").to_string()
    }

    /// Write a proposal intent: a draft correcting entry.
    fn intent(&self, name: &str, date: &str, legs: &[(&str, &str, &str)]) {
        let legs: Vec<String> = legs
            .iter()
            .map(|(side, account, amount)| {
                format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD"}}"#)
            })
            .collect();
        self.write(
            name,
            &format!(
                r#"{{"effective_date":"{date}","description":"Unrecorded March fees","legs":[{}]}}"#,
                legs.join(",")
            ),
        );
    }

    fn tb(&self) -> Json {
        data(&self.ok(&["tb", "--period", "FY2026-P03"]))
            .get("rows")
            .expect("rows")
            .clone()
    }
}

const OPEN: &[&str] = &[
    "engagement",
    "open",
    "FY26-audit",
    "--kind",
    "audit",
    "--period",
    "FY2026-P03",
    "--period",
    "FY2026-P04",
    "--overall",
    "500.00 USD",
    "--performance",
    "375.00 USD",
    "--clearly-trivial",
    "25.00 USD",
];

#[test]
fn an_engagement_proposes_books_and_passes_adjustments_and_posts_nothing_itself() {
    let f = Fixture::new();
    f.post("sale", "2026-03-10", "1000", "4000", "900.00");
    let tb_before = f.tb();

    // Open: the stated parameters, journaled once; the identical retry
    // records nothing.
    let opened = f.ok(OPEN);
    assert_eq!(text(&opened, "event"), "engagement_opened");
    let summary = data(&opened).get("engagement").unwrap();
    assert_eq!(text(summary, "kind"), "audit");
    assert_eq!(text(summary, "overall"), "500.00 USD");
    assert_eq!(text(summary, "performance"), "375.00 USD");
    assert_eq!(text(summary, "clearly_trivial"), "25.00 USD");
    assert_eq!(
        rows(summary, "scope_periods"),
        &[json::s("FY2026-P03"), json::s("FY2026-P04")]
    );
    assert_eq!(int(summary, "next_proposal"), 1);
    let head = f.head();
    let again = f.ok(OPEN);
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(f.head(), head, "an exact retry journals nothing");

    // Propose two corrections; neither posts.
    f.intent(
        "fees.json",
        "2026-03-31",
        &[("debit", "6000", "40.00"), ("credit", "2100", "40.00")],
    );
    let first = f.ok(&[
        "adjustment",
        "propose",
        "--engagement",
        "FY26-audit",
        "--intent",
        "fees.json",
    ]);
    let proposal = data(&first).get("proposal").unwrap();
    assert_eq!(text(&first, "event"), "adjustment_proposed");
    assert_eq!(int(proposal, "number"), 1);
    assert_eq!(text(proposal, "state"), "proposed");
    assert_eq!(proposal.get("decision"), Some(&Json::Null));
    assert_eq!(rows(proposal, "legs").len(), 2);
    // A produce-only proposer cannot read the chart (9c201c91, Doctrine 8), so
    // its echo names the account by vertex id alone; `show`, which reads,
    // names the same account by code below.
    let first_leg = &rows(proposal, "legs")[0];
    assert_eq!(first_leg.get("account"), Some(&Json::Null));
    let first_account_vid = text(first_leg, "account_vid").to_string();
    let head = f.head();
    let retry = f.ok(&[
        "adjustment",
        "propose",
        "--engagement",
        "FY26-audit",
        "--intent",
        "fees.json",
    ]);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(int(data(&retry).get("proposal").unwrap(), "number"), 1);
    assert_eq!(f.head(), head);
    f.intent(
        "rounding.json",
        "2026-04-02",
        &[("debit", "6000", "10.00"), ("credit", "2100", "10.00")],
    );
    let second = f.ok(&[
        "adjustment",
        "propose",
        "--engagement",
        "FY26-audit",
        "--intent",
        "rounding.json",
        "--key",
        "rounding",
    ]);
    assert_eq!(int(data(&second).get("proposal").unwrap(), "number"), 2);
    assert_eq!(f.tb(), tb_before, "a proposal never posts");

    // Planted negatives: each refused, nothing journaled.
    f.intent(
        "unbalanced.json",
        "2026-03-31",
        &[("debit", "6000", "40.00"), ("credit", "2100", "39.00")],
    );
    f.intent(
        "out-of-scope.json",
        "2026-05-15",
        &[("debit", "6000", "40.00"), ("credit", "2100", "40.00")],
    );
    f.intent(
        "summary.json",
        "2026-03-31",
        &[("debit", "6", "40.00"), ("credit", "2100", "40.00")],
    );
    for (intent, exit, id) in [
        ("unbalanced.json", 2, "FA-REF-100"),
        ("out-of-scope.json", 3, "FA-REF-183"),
        ("summary.json", 3, "FA-REF-002"),
    ] {
        f.refused(
            &[
                "adjustment",
                "propose",
                "--engagement",
                "FY26-audit",
                "--intent",
                intent,
                "--key",
                intent,
            ],
            exit,
            id,
        );
    }
    f.refused(
        &[
            "adjustment",
            "propose",
            "--engagement",
            "no-such-engagement",
            "--intent",
            "fees.json",
        ],
        3,
        "FA-REF-180",
    );
    let mut wrong_params = OPEN.to_vec();
    wrong_params[2] = "FY26-review";
    assert_eq!(wrong_params[11], "--performance");
    wrong_params[12] = "600.00 USD";
    let before = f.head();
    let (exit, error) = f.run(&wrong_params);
    assert_eq!(exit, 2, "performance above overall is a usage error");
    assert_eq!(text(data(&error), "class"), "usage", "{}", error.render());
    assert!(
        text(data(&error), "message").contains("clearly trivial <= performance <= overall"),
        "{}",
        error.render()
    );
    assert_eq!(f.head(), before);
    let mut unknown_period = OPEN.to_vec();
    unknown_period[2] = "FY99-audit";
    assert_eq!(unknown_period[5], "--period");
    unknown_period[6] = "FY2099-P01";
    f.refused(&unknown_period, 7, "FA-REF-021");

    // A third proposal with proposal 1's legs, before any correction posts.
    f.intent(
        "fees-again.json",
        "2026-03-30",
        &[("debit", "6000", "40.00"), ("credit", "2100", "40.00")],
    );
    let third = f.ok(&[
        "adjustment",
        "propose",
        "--engagement",
        "FY26-audit",
        "--intent",
        "fees-again.json",
    ]);
    assert_eq!(int(data(&third).get("proposal").unwrap(), "number"), 3);

    // The client books proposal 1 with its own posting; the booking names
    // that committed entry, whose legs equal the proposal's.
    let correction = f.post("fees-correction", "2026-03-31", "6000", "2100", "40.00");
    let booked = f.ok(&[
        "adjustment",
        "book",
        "--engagement",
        "FY26-audit",
        "--proposal",
        "1",
        "--entry",
        &format!("E:{correction}"),
    ]);
    assert_eq!(text(&booked, "event"), "adjustment_decided");
    let proposal = data(&booked).get("proposal").unwrap();
    assert_eq!(text(proposal, "state"), "booked");
    let decision = proposal.get("decision").unwrap();
    assert_eq!(text(decision, "kind"), "book");
    assert_eq!(text(decision, "entry"), correction);
    assert_eq!(decision.get("superseded_by"), Some(&Json::Null));
    // That entry does not make proposal 2's correction.
    f.refused(
        &[
            "adjustment",
            "book",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "2",
            "--entry",
            &format!("E:{correction}"),
        ],
        3,
        "FA-REF-182",
    );

    // Proposal 2 is passed with a registered reason; a decided proposal is
    // never decided again, and an unregistered reason is a usage error.
    let passed = f.ok(&[
        "adjustment",
        "pass",
        "--engagement",
        "FY26-audit",
        "--proposal",
        "2",
        "--reason",
        "ClearlyTrivial",
    ]);
    let decision = data(&passed)
        .get("proposal")
        .unwrap()
        .get("decision")
        .unwrap();
    assert_eq!(text(decision, "kind"), "pass");
    assert_eq!(text(decision, "reason"), "ClearlyTrivial");
    f.refused(
        &[
            "adjustment",
            "pass",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "1",
            "--reason",
            "Other",
            "--key",
            "second-decision",
        ],
        3,
        "FA-REF-181",
    );
    f.refused(
        &[
            "adjustment",
            "pass",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "9",
            "--reason",
            "Other",
        ],
        3,
        "FA-REF-184",
    );
    let before = f.head();
    let (exit, error) = f.run(&[
        "adjustment",
        "pass",
        "--engagement",
        "FY26-audit",
        "--proposal",
        "2",
        "--reason",
        "Immaterial",
    ]);
    assert_eq!(exit, 2, "an unregistered reason is a usage error");
    assert_eq!(text(data(&error), "class"), "usage", "{}", error.render());
    assert!(
        text(data(&error), "message")
            .contains("`Immaterial` is not a registered adjustment_pass reason"),
        "{}",
        error.render()
    );
    assert_eq!(f.head(), before);

    // One committed entry makes one correction: the third proposal, with
    // the same legs and recorded before the correction, cannot be booked by
    // the entry that booked proposal 1.
    let refusal = f.refused(
        &[
            "adjustment",
            "book",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "3",
            "--entry",
            &format!("E:{correction}"),
        ],
        3,
        "FA-REF-182",
    );
    assert!(
        text(data(&refusal), "message").contains("already books proposal 1"),
        "{}",
        refusal.render()
    );

    // The summary of uncorrected misstatements holds the passed proposal
    // only: had it been booked, income 10.00 lower and accrued liabilities
    // 10.00 higher, within every stated parameter.
    let sud = f.ok(&["engagement", "sud", "FY26-audit"]);
    let sud = data(&sud);
    let items = rows(sud, "items");
    assert_eq!(items.len(), 1, "{}", sud.render());
    assert_eq!(int(&items[0], "number"), 2);
    assert_eq!(text(&items[0], "reason"), "ClearlyTrivial");
    let effect = items[0].get("effect").unwrap();
    assert_eq!(text(effect, "income"), "-10.00 USD");
    assert_eq!(text(effect, "liabilities"), "10.00 USD");
    assert_eq!(text(effect, "assets"), "0.00 USD");
    assert_eq!(items[0].get("clearly_trivial"), Some(&Json::Bool(true)));
    assert_eq!(text(sud, "rollover_income"), "-10.00 USD");
    assert_eq!(
        text(sud.get("iron_curtain").unwrap(), "liabilities"),
        "10.00 USD"
    );
    assert_eq!(sud.get("exceeds_performance"), Some(&Json::Bool(false)));
    assert_eq!(sud.get("exceeds_overall"), Some(&Json::Bool(false)));
    assert_eq!(
        sud.get("prior_period_carry_forward"),
        Some(&Json::Bool(false))
    );
    // Per statement line: the passed accrual (Dr 6000 fees, Cr 2100 accrued
    // liabilities, 10.00) under each line's own sign, formula lines as the
    // statement computes them.
    let lines = |statement: &Json| -> Vec<(String, String)> {
        rows(statement, "lines")
            .iter()
            .map(|line| {
                (
                    text(line, "code").to_string(),
                    text(line, "amount").to_string(),
                )
            })
            .collect()
    };
    let pairs = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(code, amount)| (code.to_string(), amount.to_string()))
            .collect()
    };
    let rollover = sud.get("rollover_lines").unwrap();
    assert_eq!(text(rollover, "definition"), "income-statement");
    assert_eq!(
        lines(rollover),
        pairs(&[
            ("revenue", "0.00 USD"),
            ("expense", "10.00 USD"),
            ("net_income", "-10.00 USD"),
        ])
    );
    let iron_curtain = sud.get("iron_curtain_lines").unwrap();
    assert_eq!(text(iron_curtain, "definition"), "balance-sheet");
    assert_eq!(
        lines(iron_curtain),
        pairs(&[
            ("assets", "0.00 USD"),
            ("liabilities", "10.00 USD"),
            ("equity", "0.00 USD"),
            ("unclosed_revenue", "0.00 USD"),
            ("unclosed_expense", "10.00 USD"),
            ("unclosed_earnings", "-10.00 USD"),
            ("total_equity", "-10.00 USD"),
            ("liabilities_and_equity", "0.00 USD"),
            ("balance_check", "0.00 USD"),
        ]),
        "a balanced correction leaves the balance check at zero"
    );
    // The classified presets name finer lines and place accounts by role: a
    // chart that assigns none is refused, naming the command that does. Once
    // 2100 is an accrued expense, it is on accrued liabilities.
    let classified_args = [
        "engagement",
        "sud",
        "FY26-audit",
        "--definition",
        "us_gaap_small_company_balance_sheet",
        "--definition",
        "us_gaap_small_company_income_statement",
    ];
    let (status, refusal) = f.run(&classified_args);
    assert_eq!(status, 3, "{}", refusal.render());
    assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-152");
    assert!(
        refusal
            .render()
            .contains("no account of this chart has a role"),
        "{}",
        refusal.render()
    );
    assert!(
        refusal.render().contains("fa chart role <account> <role>"),
        "{}",
        refusal.render()
    );
    f.ok(&["chart", "role", "2100", "accrued_expense"]);
    let classified = f.ok(&classified_args);
    let classified = data(&classified);
    let by_code = |statement: &Json, code: &str| -> String {
        rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code)
            .map(|line| text(line, "amount").to_string())
            .unwrap_or_else(|| panic!("no line {code} in {}", statement.render()))
    };
    let classified_balance = classified.get("iron_curtain_lines").unwrap();
    assert_eq!(
        text(classified_balance, "definition"),
        "us_gaap_small_company_balance_sheet"
    );
    assert_eq!(
        by_code(classified_balance, "accrued_liabilities"),
        "10.00 USD"
    );
    assert_eq!(by_code(classified_balance, "accounts_payable"), "0.00 USD");
    let classified_income = classified.get("rollover_lines").unwrap();
    assert_eq!(by_code(classified_income, "net_income"), "-10.00 USD");
    assert_eq!(
        sud.get("items"),
        classified.get("items"),
        "the definitions only attribute the same items"
    );
    // Two balance sheets, or a name lint does not take, are refused.
    for definitions in [
        &["balance-sheet", "us_gaap_small_company_balance_sheet"][..],
        &["no-such-definition"][..],
    ] {
        let mut args = vec!["engagement", "sud", "FY26-audit"];
        for name in definitions {
            args.extend(["--definition", *name]);
        }
        let (status, output) = f.run(&args);
        assert_eq!(status, 2, "{definitions:?}: {}", output.render());
    }

    // Show and list: the journal states both decisions and the open third.
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let summary = data(&shown).get("engagement").unwrap();
    assert_eq!(
        (
            int(summary, "proposed"),
            int(summary, "booked"),
            int(summary, "passed")
        ),
        (1, 1, 1)
    );
    let states: Vec<&str> = rows(data(&shown), "proposals")
        .iter()
        .map(|p| text(p, "state"))
        .collect();
    assert_eq!(states, ["booked", "passed", "proposed"]);
    let first_shown = rows(data(&shown), "proposals")
        .iter()
        .find(|p| int(p, "number") == 1)
        .expect("proposal 1 is shown");
    let shown_leg = &rows(first_shown, "legs")[0];
    assert_eq!(text(shown_leg, "account"), "6000");
    assert_eq!(text(shown_leg, "account_vid"), first_account_vid);
    let listed = f.ok(&["engagement", "list"]);
    assert_eq!(rows(data(&listed), "engagements").len(), 1);
}

/// The classified balance sheet places accounts by the roles they hold, not
/// by their numbers (fa-r8zg.36). A passed 20.00 increase of the allowance on
/// receivables, `1250` in the shipped US chart, takes net receivables down by
/// 20.00. The earlier layout read every 12xx account as inventory.
///
/// Planted: without its role, the same account is on other assets, and the
/// summary names it there instead of passing it off as placed.
#[test]
fn a_passed_receivable_adjustment_lands_on_receivables() {
    let f = Fixture::new();
    for (code, name) in [
        ("1200", "Accounts receivable"),
        ("1250", "Allowance for credit losses"),
    ] {
        let file = format!("{code}.json");
        f.write(
            &file,
            &format!(r#"{{"code":"{code}","name":"{name}","type":"Asset","unit":"USD"}}"#),
        );
        f.ok(&["chart", "open", &file, "--opened", "2026-01-01"]);
    }
    f.ok(&["chart", "role", "1000", "cash"]);
    f.ok(&["chart", "role", "1200", "receivable"]);
    f.ok(&["chart", "role", "1250", "receivable_allowance"]);
    f.ok(OPEN);
    f.intent(
        "allowance.json",
        "2026-03-31",
        &[("debit", "6000", "20.00"), ("credit", "1250", "20.00")],
    );
    f.ok(&[
        "adjustment",
        "propose",
        "--engagement",
        "FY26-audit",
        "--intent",
        "allowance.json",
    ]);
    f.ok(&[
        "adjustment",
        "pass",
        "--engagement",
        "FY26-audit",
        "--proposal",
        "1",
        "--reason",
        "ClearlyTrivial",
    ]);
    let balance = || {
        let sud = f.ok(&[
            "engagement",
            "sud",
            "FY26-audit",
            "--definition",
            "us_gaap_small_company_balance_sheet",
        ]);
        data(&sud).get("iron_curtain_lines").unwrap().clone()
    };
    let amount = |statement: &Json, code: &str| -> String {
        rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code)
            .map(|line| text(line, "amount").to_string())
            .unwrap_or_else(|| panic!("no line {code} in {}", statement.render()))
    };
    let absorbed = |statement: &Json| -> Vec<(String, String)> {
        rows(statement, "absorbed")
            .iter()
            .map(|row| {
                (
                    text(row, "account").to_string(),
                    text(row, "line").to_string(),
                )
            })
            .collect()
    };

    let placed = balance();
    assert_eq!(amount(&placed, "accounts_receivable"), "-20.00 USD");
    assert_eq!(amount(&placed, "inventory"), "0.00 USD");
    assert_eq!(amount(&placed, "current_assets"), "-20.00 USD");
    assert_eq!(amount(&placed, "retained_earnings"), "-20.00 USD");
    assert_eq!(absorbed(&placed), []);

    f.ok(&["chart", "role", "1250", "receivable_allowance", "--remove"]);
    let unplaced = balance();
    assert_eq!(amount(&unplaced, "accounts_receivable"), "0.00 USD");
    assert_eq!(amount(&unplaced, "other_assets"), "-20.00 USD");
    assert_eq!(
        absorbed(&unplaced),
        [("1250".to_string(), "other_assets".to_string())]
    );
}

/// Booking names the correction that stands: recorded after its proposal,
/// effective in the proposal's period, never reversed. A booking whose
/// entry is reversed later is uncorrected again in the summary, with the
/// decision still on the record.
#[test]
fn booking_names_the_standing_correction_after_its_proposal_in_its_period() {
    let f = Fixture::new();
    f.ok(OPEN);
    let propose = |name: &str, date: &str, amount: &str| {
        f.intent(
            name,
            date,
            &[("debit", "6000", amount), ("credit", "2100", amount)],
        );
        let proposed = f.ok(&[
            "adjustment",
            "propose",
            "--engagement",
            "FY26-audit",
            "--intent",
            name,
        ]);
        int(data(&proposed).get("proposal").unwrap(), "number").to_string()
    };
    let book_args = |proposal: &str, entry: &str| -> Vec<String> {
        [
            "adjustment",
            "book",
            "--engagement",
            "FY26-audit",
            "--proposal",
            proposal,
            "--entry",
            &format!("E:{entry}"),
        ]
        .map(str::to_string)
        .to_vec()
    };
    let refuse_book = |proposal: &str, entry: &str, why: &str| {
        let args = book_args(proposal, entry);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let refusal = f.refused(&args, 3, "FA-REF-182");
        assert!(
            text(data(&refusal), "message").contains(why),
            "{why}: {}",
            refusal.render()
        );
    };

    // An entry recorded before the proposal is not its correction.
    let early = f.post("early", "2026-03-20", "6000", "2100", "15.00");
    let first = propose("proposal-early.json", "2026-03-20", "15.00");
    refuse_book(&first, &early, "before the proposal");

    // An entry effective in another scope period is not its correction.
    let second = propose("proposal-april.json", "2026-03-25", "12.00");
    let april = f.post("april", "2026-04-05", "6000", "2100", "12.00");
    refuse_book(&second, &april, "outside the proposal's period FY2026-P03");

    // A reversed entry no longer makes the correction.
    let third = propose("proposal-reversed.json", "2026-03-26", "13.00");
    let reversed = f.post("reversed", "2026-03-26", "6000", "2100", "13.00");
    f.ok(&["reverse", &reversed, "--reason", "WrongAmount"]);
    refuse_book(&third, &reversed, "superseded by entry");

    // A standing correction books; reversing it later makes the proposal
    // uncorrected again, its booking still on the record.
    let fourth = propose("proposal-standing.json", "2026-03-27", "14.00");
    let standing = f.post("standing", "2026-03-27", "6000", "2100", "14.00");
    let args = book_args(&fourth, &standing);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    f.ok(&args);
    let sud = f.ok(&["engagement", "sud", "FY26-audit"]);
    assert!(rows(data(&sud), "items").is_empty(), "{}", sud.render());
    let reversal = f.ok(&["reverse", &standing, "--reason", "WrongAmount"]);
    let reversal = text(data(&reversal), "vid").to_string();
    let sud = f.ok(&["engagement", "sud", "FY26-audit"]);
    let items = rows(data(&sud), "items");
    assert_eq!(items.len(), 1, "{}", sud.render());
    assert_eq!(int(&items[0], "number").to_string(), fourth);
    assert_eq!(items[0].get("reason"), Some(&Json::Null));
    assert_eq!(text(&items[0], "booked_entry"), standing);
    assert_eq!(text(&items[0], "superseded_by"), reversal);
    let effect = items[0].get("effect").unwrap();
    assert_eq!(text(effect, "income"), "-14.00 USD");
    assert_eq!(text(effect, "liabilities"), "14.00 USD");
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let booked = rows(data(&shown), "proposals")
        .iter()
        .find(|p| int(p, "number").to_string() == fourth)
        .unwrap();
    assert_eq!(text(booked, "state"), "booked");
    let decision = booked.get("decision").unwrap();
    assert_eq!(text(decision, "entry"), standing);
    assert_eq!(text(decision, "superseded_by"), reversal);
}

#[test]
fn engagement_records_need_produce_and_never_come_from_an_agent() {
    let f = Fixture::new();
    f.ok(OPEN);
    f.intent(
        "fees.json",
        "2026-03-31",
        &[("debit", "6000", "40.00"), ("credit", "2100", "40.00")],
    );
    let issue = |holder: &str, profile: &str, ops: &[&str]| {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            profile,
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ];
        // The issuer must hold what it issues: never a widening.
        for op in ops {
            args.extend(["--op", op, "--grant", op]);
        }
        f.ok(&args);
        token
    };
    // A reader reads the engagement but proposes nothing (missing produce).
    let reader = issue("engagement-reader", "human", &["read"]);
    f.ok(&["--token", &reader, "engagement", "show", "FY26-audit"]);
    f.refused(
        &[
            "--token",
            &reader,
            "adjustment",
            "propose",
            "--engagement",
            "FY26-audit",
            "--intent",
            "fees.json",
        ],
        7,
        "FA-REF-011",
    );
    // The owner proposes twice and posts the first correction.
    for key in ["first", "second"] {
        f.ok(&[
            "adjustment",
            "propose",
            "--engagement",
            "FY26-audit",
            "--intent",
            "fees.json",
            "--key",
            key,
        ]);
    }
    let correction = f.post("fees-correction", "2026-03-31", "6000", "2100", "40.00");
    let entry = format!("E:{correction}");
    fn book<'a>(token: &'a str, entry: &'a str) -> Vec<&'a str> {
        vec![
            "--token",
            token,
            "adjustment",
            "book",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "1",
            "--entry",
            entry,
        ]
    }
    fn pass(token: &str) -> Vec<&str> {
        vec![
            "--token",
            token,
            "adjustment",
            "pass",
            "--engagement",
            "FY26-audit",
            "--proposal",
            "2",
            "--reason",
            "Other",
        ]
    }

    // An Agent holding read and produce still journals no trunk record:
    // neither an engagement, a proposal, a booking nor a pass.
    let agent = issue("engagement-agent", "agent", &["read", "produce"]);
    let mut agent_open = vec!["--token", agent.as_str()];
    agent_open.extend(OPEN);
    agent_open[4] = "FY26-agent";
    f.refused(&agent_open, 7, "FA-REF-013");
    f.refused(
        &[
            "--token",
            &agent,
            "adjustment",
            "propose",
            "--engagement",
            "FY26-audit",
            "--intent",
            "fees.json",
        ],
        7,
        "FA-REF-013",
    );
    f.refused(&book(&agent, &entry), 7, "FA-REF-013");
    f.refused(&pass(&agent), 7, "FA-REF-013");

    // Produce alone passes (it reads nothing it does not own) but never
    // books: booking reads the entry it names, which needs read.
    let producer = issue("engagement-producer", "human", &["produce"]);
    f.refused(&book(&producer, &entry), 7, "FA-REF-011");
    f.ok(&pass(&producer));
    let booker = issue("engagement-booker", "human", &["read", "produce"]);
    f.ok(&book(&booker, &entry));
}

/// AS 1215.15/.16: documentation completes once, within 45 days after the
/// report release date; the workpaper index and the proposals stay
/// append-only, and every addition after the completion is marked.
#[test]
fn documentation_completes_once_within_45_days_and_marks_every_later_addition() {
    let f = Fixture::new();
    f.ok(OPEN);
    let workpaper = |name: &str| {
        f.write(name, &format!("Workpaper {name}"));
        let added = f.ok(&[
            "document",
            "add",
            name,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ]);
        text(data(&added), "oid").to_string()
    };
    let file = |oid: &str| f.ok(&["engagement", "file", "FY26-audit", "--document", oid]);
    let before = workpaper("planning.txt");
    let filed = file(&before);
    assert_eq!(text(&filed, "event"), "engagement_workpaper_filed");
    assert_eq!(
        data(&filed).get("added_after_completion"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        data(&file(&before)).get("already_recorded"),
        Some(&Json::Bool(true)),
        "a document is filed once"
    );
    let refiled = f.refused(
        &[
            "engagement",
            "file",
            "FY26-audit",
            "--document",
            &before,
            "--key",
            "again",
        ],
        6,
        "FA-REF-032",
    );
    assert!(
        text(data(&refiled), "message").contains("is already in engagement `FY26-audit`'s index"),
        "{}",
        refiled.render()
    );
    f.refused(
        &[
            "engagement",
            "file",
            "FY26-audit",
            "--document",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ],
        3,
        "FA-REF-081",
    );
    f.intent(
        "fees.json",
        "2026-03-31",
        &[("debit", "6000", "40.00"), ("credit", "2100", "40.00")],
    );
    let propose = |key: &str| {
        f.ok(&[
            "adjustment",
            "propose",
            "--engagement",
            "FY26-audit",
            "--intent",
            "fees.json",
            "--key",
            key,
        ])
    };
    propose("before");

    // The engagement was opened without a report release date, so the
    // completion names it; the completion date lies within 45 days after it.
    let complete = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut args = vec!["engagement", "complete", "FY26-audit"];
        args.extend_from_slice(extra);
        args
    };
    f.refused(
        &complete(&["--completion-date", "2026-05-01"]),
        3,
        "FA-REF-190",
    );
    for late in ["2026-05-31", "2026-04-14"] {
        f.refused(
            &complete(&["--report-release", "2026-04-15", "--completion-date", late]),
            3,
            "FA-REF-190",
        );
    }
    let on_time = complete(&[
        "--report-release",
        "2026-04-15",
        "--completion-date",
        "2026-05-30",
    ]);
    let completed = f.ok(&on_time);
    assert_eq!(
        text(&completed, "event"),
        "engagement_documentation_completed"
    );
    let documentation = data(&completed).get("documentation").unwrap();
    assert_eq!(text(documentation, "report_release"), "2026-04-15");
    assert_eq!(text(documentation, "completion_date"), "2026-05-30");
    assert_eq!(
        data(&f.ok(&on_time)).get("already_recorded"),
        Some(&Json::Bool(true)),
        "the identical completion retried is the recorded one"
    );
    let mut again = on_time.clone();
    again.extend(["--key", "second"]);
    f.refused(&again, 3, "FA-REF-190");

    // After completion: a new workpaper, a new proposal and a decision are
    // additions, each marked; the earlier filing stays as it was.
    let after = workpaper("subsequent.txt");
    assert_eq!(
        data(&file(&after)).get("added_after_completion"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        data(&file(&before)).get("added_after_completion"),
        Some(&Json::Bool(false)),
        "retrying the earlier filing returns it as it was recorded"
    );
    propose("after");
    f.ok(&[
        "adjustment",
        "pass",
        "--engagement",
        "FY26-audit",
        "--proposal",
        "1",
        "--reason",
        "ClearlyTrivial",
    ]);

    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let shown = data(&shown);
    assert_eq!(
        text(shown.get("engagement").unwrap(), "state"),
        "documentation_complete"
    );
    let documentation = shown.get("documentation").unwrap();
    assert_eq!(text(documentation, "completion_date"), "2026-05-30");
    let workpapers: Vec<(String, bool)> = rows(shown, "workpapers")
        .iter()
        .map(|w| {
            (
                text(w, "document").to_string(),
                w.get("added_after_completion") == Some(&Json::Bool(true)),
            )
        })
        .collect();
    assert_eq!(workpapers, [(before, false), (after, true)]);
    let proposals = rows(shown, "proposals");
    assert_eq!(proposals.len(), 2);
    assert_eq!(
        proposals[0].get("added_after_completion"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        proposals[0]
            .get("decision")
            .and_then(|d| d.get("added_after_completion")),
        Some(&Json::Bool(true)),
        "a decision recorded after the completion is an addition"
    );
    assert_eq!(
        proposals[1].get("added_after_completion"),
        Some(&Json::Bool(true))
    );
}

/// AS 2310 / AS 2805: the auditor attests what a party confirmed, management
/// attests its representations, and the engagement's workpaper index grades
/// a confirmation audit-grade only when its firm principal received it.
#[test]
fn confirmations_and_representations_are_attested_and_graded_in_the_workpaper_index() {
    let f = Fixture::new();
    f.ok(OPEN);
    f.write(
        "customer.json",
        r#"{"code":"C-1","kind":"Customer","name":"Big Customer"}"#,
    );
    f.ok(&["party", "add", "customer.json"]);
    let document = |name: &str, kind: &str, by: Option<&str>| {
        f.write(name, &format!("{kind} document {name}"));
        let mut args = vec![
            "document",
            "add",
            name,
            "--kind",
            kind,
            "--grade",
            "HumanUpload",
        ];
        if let Some(principal) = by {
            args.extend(["--as", principal]);
        }
        text(data(&f.ok(&args)), "oid").to_string()
    };
    // One confirmation came straight to the auditor; one was routed
    // through the client's controller.
    let direct = document("direct.txt", "Confirmation", None);
    let routed = document("routed.txt", "Confirmation", Some("client-controller"));
    let letter = document("letter.txt", "Representation", None);
    let confirm = |oid: &str, balance: &str| {
        vec![
            "document".to_string(),
            "attest".into(),
            "confirmed".into(),
            oid.to_string(),
            "--party".into(),
            "C-1".into(),
            "--balance".into(),
            balance.to_string(),
            "--as-of".into(),
            "2026-03-31".into(),
        ]
    };
    fn strs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let confirmed = f.ok(&strs(&confirm(&direct, "1200.00 USD")));
    assert_eq!(text(data(&confirmed), "claim"), "Confirmed");
    assert_eq!(
        data(&f.ok(&strs(&confirm(&direct, "1200.00 USD")))).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    f.ok(&strs(&confirm(&routed, "800.00 USD")));
    // A receipt is not a confirmation, and the party must be one the book has.
    f.refused(&strs(&confirm(&f.evidence, "1.00 USD")), 3, "FA-REF-110");
    let mut unknown_party = confirm(&routed, "800.00 USD");
    unknown_party[5] = "NO-SUCH".into();
    f.refused(&strs(&unknown_party), 3, "FA-REF-110");
    let represented = f.ok(&[
        "document",
        "attest",
        "represented",
        &letter,
        "--claim",
        "All transactions are recorded",
        "--claim",
        "No fraud involving management is known",
        "--as-of",
        "2026-04-15",
    ]);
    assert_eq!(text(data(&represented), "claim"), "Represented");
    let (status, _) = f.run(&[
        "document",
        "attest",
        "represented",
        &letter,
        "--as-of",
        "2026-04-15",
    ]);
    assert_eq!(status, 2, "a representation states at least one claim");

    for oid in [&direct, &routed, &letter] {
        f.ok(&["engagement", "file", "FY26-audit", "--document", oid]);
    }
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let workpapers = rows(data(&shown), "workpapers");
    assert_eq!(workpapers.len(), 3);
    let confirmation = |i: usize| workpapers[i].get("confirmation").expect("confirmation");
    assert_eq!(text(confirmation(0), "balance"), "1200.00 USD");
    assert_eq!(
        confirmation(0).get("audit_grade"),
        Some(&Json::Bool(true)),
        "received by the engagement's firm principal"
    );
    assert_eq!(text(confirmation(1), "balance"), "800.00 USD");
    assert_eq!(
        confirmation(1).get("audit_grade"),
        Some(&Json::Bool(false)),
        "received by the client's controller, not the auditor"
    );
    assert_ne!(
        text(confirmation(1), "received_by"),
        text(confirmation(0), "received_by")
    );
    assert_eq!(workpapers[2].get("confirmation"), Some(&Json::Null));
    let representation = workpapers[2].get("representation").unwrap();
    assert_eq!(int(representation, "claims"), 2);
    assert_eq!(text(representation, "as_of"), "2026-04-15");
}

/// Plan §8.2, SAB 108: an immaterial prior-period error corrected in the
/// current period without a case is an Adjusting entry naming the earlier
/// period. It misstates this period's income, so the summary counts it under
/// the rollover method; the period-end balance sheet it corrected carries
/// nothing for it under the iron curtain. Once reversed it no longer counts.
#[test]
fn an_out_of_period_correction_misstates_rollover_income_until_it_is_reversed() {
    let f = Fixture::new();
    f.ok(OPEN);
    // February's unrecorded fees, 400.00, expensed in March.
    let adjusting = |key: &str, class: &str, relates_to: Option<&str>| -> String {
        let name = format!("{key}.json");
        let marker = relates_to
            .map(|period| format!(r#","prior_period_error":"{period}""#))
            .unwrap_or_default();
        f.write(
            &name,
            &format!(
                r#"{{"class":"{class}","idempotency_key":"{key}","effective_date":"2026-03-20"{marker},"legs":[{{"side":"debit","account":"6000","amount":"400.00 USD"}},{{"side":"credit","account":"2100","amount":"400.00 USD"}}]}}"#
            ),
        );
        name
    };
    // Planted negatives, nothing journaled: the marker names an earlier
    // period of the calendar, on an Adjusting entry only.
    for period in ["FY2026-P03", "FY2026-P04", "FY2026-P99"] {
        let intent = adjusting(&format!("bad-{period}"), "Adjusting", Some(period));
        f.refused(
            &["post", "--intent", &intent, "--evidence", &f.evidence],
            2,
            "FA-REF-100",
        );
    }
    let original = adjusting("original", "Original", None);
    let before = f.head();
    let (status, output) = f.run(&[
        "post",
        "--intent",
        &original,
        "--evidence",
        &f.evidence,
        "--prior-period-error",
        "FY2026-P02",
    ]);
    assert_eq!(status, 2, "{}", output.render());
    assert_eq!(f.head(), before + f.access_events_since(before));

    let intent = adjusting("out-of-period", "Adjusting", Some("FY2026-P02"));
    let posted = f.ok(&["post", "--intent", &intent, "--evidence", &f.evidence]);
    let entry = text(data(&posted), "vid").to_string();
    let sud = f.ok(&["engagement", "sud", "FY26-audit"]);
    let sud = data(&sud);
    assert!(rows(sud, "items").is_empty(), "{}", sud.render());
    let out_of_period = rows(sud, "out_of_period");
    assert_eq!(out_of_period.len(), 1, "{}", sud.render());
    assert_eq!(text(&out_of_period[0], "entry"), entry);
    assert_eq!(text(&out_of_period[0], "relates_to"), "FY2026-P02");
    let effect = out_of_period[0].get("effect").unwrap();
    assert_eq!(text(effect, "income"), "400.00 USD", "income understated");
    assert_eq!(
        text(effect, "equity"),
        "-400.00 USD",
        "against opening retained earnings"
    );
    assert_eq!(
        out_of_period[0].get("clearly_trivial"),
        Some(&Json::Bool(false))
    );
    assert_eq!(text(sud, "rollover_income"), "400.00 USD");
    let iron_curtain = sud.get("iron_curtain").unwrap();
    for line in ["income", "assets", "liabilities", "equity"] {
        assert_eq!(text(iron_curtain, line), "0.00 USD", "{line}");
    }
    // 400.00 under rollover: above performance (375.00), within overall.
    assert_eq!(sud.get("exceeds_performance"), Some(&Json::Bool(true)));
    assert_eq!(sud.get("exceeds_overall"), Some(&Json::Bool(false)));
    let lines = |statement: &Json| -> Vec<(String, String)> {
        rows(statement, "lines")
            .iter()
            .map(|line| {
                (
                    text(line, "code").to_string(),
                    text(line, "amount").to_string(),
                )
            })
            .collect()
    };
    let pairs = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(code, amount)| (code.to_string(), amount.to_string()))
            .collect()
    };
    assert_eq!(
        lines(sud.get("rollover_lines").unwrap()),
        pairs(&[
            ("revenue", "0.00 USD"),
            ("expense", "-400.00 USD"),
            ("net_income", "400.00 USD"),
        ]),
        "this period's expense is overstated by last period's fees"
    );
    assert!(
        lines(sud.get("iron_curtain_lines").unwrap())
            .iter()
            .all(|(_, amount)| amount == "0.00 USD"),
        "{}",
        sud.render()
    );

    // Reversed, the correction no longer stands and no longer counts.
    f.ok(&["reverse", &entry, "--reason", "WrongPeriod"]);
    let sud = f.ok(&["engagement", "sud", "FY26-audit"]);
    let sud = data(&sud);
    assert!(rows(sud, "out_of_period").is_empty(), "{}", sud.render());
    assert_eq!(text(sud, "rollover_income"), "0.00 USD");
}

/// SAB 108 carry-forward: the auditor states which of the prior
/// engagement's uncorrected misstatements turned around in this period and
/// which an out-of-period correction here corrected; the rest are still
/// uncorrected at this period's end. The summary counts each under the
/// method its fate decides, and the latest carry-forward governs.
#[test]
fn a_carry_forward_brings_the_prior_engagements_misstatements_under_both_methods() {
    let f = Fixture::new();
    let open = |id: &str, period: &str| {
        f.ok(&[
            "engagement",
            "open",
            id,
            "--kind",
            "audit",
            "--period",
            period,
            "--overall",
            "500.00 USD",
            "--performance",
            "375.00 USD",
            "--clearly-trivial",
            "25.00 USD",
        ]);
    };
    open("march", "FY2026-P03");
    open("april", "FY2026-P04");
    // March left three fee accruals uncorrected: 10.00, 20.00 and 40.00.
    for (number, amount) in [("1", "10.00"), ("2", "20.00"), ("3", "40.00")] {
        let name = format!("accrual-{number}.json");
        f.intent(
            &name,
            "2026-03-31",
            &[("debit", "6000", amount), ("credit", "2100", amount)],
        );
        f.ok(&[
            "adjustment",
            "propose",
            "--engagement",
            "march",
            "--intent",
            &name,
            "--key",
            &name,
        ]);
        f.ok(&[
            "adjustment",
            "pass",
            "--engagement",
            "march",
            "--proposal",
            number,
            "--reason",
            "ClearlyTrivial",
        ]);
    }

    // Planted negatives, nothing journaled: itself, a prior that does not
    // precede, a proposal that is not an uncorrected one, an unknown prior,
    // and a proposal stated both turned around and corrected.
    let carry = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut args = vec!["engagement", "carry-forward"];
        args.extend_from_slice(extra);
        args
    };
    f.refused(&carry(&["april", "--from", "april"]), 3, "FA-REF-191");
    f.refused(&carry(&["march", "--from", "april"]), 3, "FA-REF-191");
    f.refused(
        &carry(&["april", "--from", "march", "--turned-around", "9"]),
        3,
        "FA-REF-191",
    );
    f.refused(&carry(&["april", "--from", "no-such"]), 3, "FA-REF-180");
    f.refused(
        &carry(&[
            "april",
            "--from",
            "march",
            "--turned-around",
            "2",
            "--corrected",
            "2",
        ]),
        2,
        "FA-REF-100",
    );

    let carried = f.ok(&carry(&[
        "april",
        "--from",
        "march",
        "--turned-around",
        "2",
        "--corrected",
        "3",
    ]));
    assert_eq!(text(&carried, "event"), "engagement_carry_forward_recorded");
    assert_eq!(text(data(&carried), "prior"), "march");
    // On April's balance sheet, March's uncorrected fees are opening retained
    // earnings: the closing routes name that equity account. Without them
    // the lines are refused, naming the account.
    let unrouted = f.refused(&["engagement", "sud", "april"], 2, "FA-REF-100");
    assert!(
        text(data(&unrouted), "message").contains("`6000`")
            && text(data(&unrouted), "fix").contains("fa close map"),
        "{}",
        unrouted.render()
    );
    f.write(
        "retained.json",
        r#"{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"}"#,
    );
    f.ok(&["chart", "open", "retained.json", "--opened", "2026-01-01"]);
    f.ok(&[
        "close",
        "map",
        "--route",
        "4000:3000",
        "--route",
        "6000:3000",
        "--effective-from",
        "2026-01-01",
        "--key",
        "routes",
    ]);
    let sud = f.ok(&["engagement", "sud", "april"]);
    let sud = data(&sud);
    assert!(rows(sud, "items").is_empty(), "{}", sud.render());
    assert_eq!(text(sud, "carried_from"), "march");
    assert_eq!(
        sud.get("prior_period_carry_forward"),
        Some(&Json::Bool(true))
    );
    let carried = rows(sud, "carried");
    assert_eq!(
        carried
            .iter()
            .map(|c| (int(c, "prior_number"), text(c, "carried")))
            .collect::<Vec<_>>(),
        [(1, "Uncorrected"), (2, "TurnedAround"), (3, "Corrected")]
    );
    let effect = |i: usize, line: &str| text(carried[i].get("effect").unwrap(), line).to_string();
    // Still uncorrected: accrued liabilities 10.00 short at April's end,
    // March's expense now in opening retained earnings.
    assert_eq!(effect(0, "liabilities"), "10.00 USD");
    assert_eq!(effect(0, "equity"), "-10.00 USD");
    assert_eq!(effect(0, "income"), "0.00 USD");
    // Turned around: April's income took March's 20.00 of fees.
    assert_eq!(effect(1, "income"), "20.00 USD");
    assert_eq!(effect(1, "equity"), "-20.00 USD");
    assert_eq!(effect(2, "income"), "0.00 USD");
    assert_eq!(effect(2, "liabilities"), "0.00 USD");
    assert_eq!(text(sud, "rollover_income"), "20.00 USD");
    let iron_curtain = sud.get("iron_curtain").unwrap();
    assert_eq!(text(iron_curtain, "liabilities"), "10.00 USD");
    assert_eq!(text(iron_curtain, "equity"), "-10.00 USD");
    assert_eq!(text(iron_curtain, "income"), "0.00 USD");
    // Per line: the turned-around fees reversed on April's income
    // statement; the uncorrected fees on its balance sheet, the expense
    // routed to retained earnings (3000), so equity, not unclosed earnings.
    let lines = |statement: &Json| -> Vec<(String, String)> {
        rows(statement, "lines")
            .iter()
            .map(|line| {
                (
                    text(line, "code").to_string(),
                    text(line, "amount").to_string(),
                )
            })
            .collect()
    };
    let pairs = |expected: &[(&str, &str)]| -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(code, amount)| (code.to_string(), amount.to_string()))
            .collect()
    };
    assert_eq!(
        lines(sud.get("rollover_lines").unwrap()),
        pairs(&[
            ("revenue", "0.00 USD"),
            ("expense", "-20.00 USD"),
            ("net_income", "20.00 USD"),
        ])
    );
    assert_eq!(
        lines(sud.get("iron_curtain_lines").unwrap()),
        pairs(&[
            ("assets", "0.00 USD"),
            ("liabilities", "10.00 USD"),
            ("equity", "-10.00 USD"),
            ("unclosed_revenue", "0.00 USD"),
            ("unclosed_expense", "0.00 USD"),
            ("unclosed_earnings", "0.00 USD"),
            ("total_equity", "-10.00 USD"),
            ("liabilities_and_equity", "0.00 USD"),
            ("balance_check", "0.00 USD"),
        ]),
        "the lines total the iron curtain and the balance check stays zero"
    );

    // A later carry-forward governs; the first stays on the record.
    f.ok(&carry(&["april", "--from", "march", "--key", "restated"]));
    let sud = f.ok(&["engagement", "sud", "april"]);
    let sud = data(&sud);
    assert_eq!(text(sud, "rollover_income"), "0.00 USD");
    assert_eq!(
        text(sud.get("iron_curtain").unwrap(), "liabilities"),
        "70.00 USD"
    );
    let shown = f.ok(&["engagement", "show", "april"]);
    let history = rows(data(&shown), "carry_forwards");
    assert_eq!(history.len(), 2, "{}", shown.render());
    assert_eq!(text(&history[0], "prior"), "march");
    assert_eq!(
        history[0].get("turned_around"),
        Some(&Json::Arr(vec![Json::Int(2)]))
    );
    assert_eq!(
        history[1].get("turned_around"),
        Some(&Json::Arr(Vec::new()))
    );
}

#[test]
fn carried_sources_remain_distinct_and_resolve_after_multiple_engagements() {
    let f = Fixture::new();
    f.write(
        "retained-chain.json",
        r#"{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"}"#,
    );
    f.ok(&[
        "chart",
        "open",
        "retained-chain.json",
        "--opened",
        "2026-01-01",
    ]);
    f.ok(&[
        "close",
        "map",
        "--route",
        "4000:3000",
        "--route",
        "6000:3000",
        "--effective-from",
        "2026-01-01",
        "--key",
        "chain-routes",
    ]);
    for (engagement, period) in [
        ("march", "FY2026-P03"),
        ("april", "FY2026-P04"),
        ("may", "FY2026-P05"),
        ("june", "FY2026-P06"),
    ] {
        f.ok(&[
            "engagement",
            "open",
            engagement,
            "--kind",
            "audit",
            "--period",
            period,
            "--overall",
            "500.00 USD",
            "--performance",
            "375.00 USD",
            "--clearly-trivial",
            "25.00 USD",
        ]);
    }
    // Both engagements have proposal 1. Its originating engagement must
    // remain part of the identity through every later carry-forward.
    for (engagement, date, amount) in [
        ("march", "2026-03-31", "40.00"),
        ("april", "2026-04-30", "70.00"),
    ] {
        let name = format!("{engagement}-chain.json");
        f.intent(
            &name,
            date,
            &[("debit", "6000", amount), ("credit", "2100", amount)],
        );
        f.ok(&[
            "adjustment",
            "propose",
            "--engagement",
            engagement,
            "--intent",
            &name,
            "--key",
            &name,
        ]);
        f.ok(&[
            "adjustment",
            "pass",
            "--engagement",
            engagement,
            "--proposal",
            "1",
            "--reason",
            "ManagementDeclined",
        ]);
    }
    f.ok(&["engagement", "carry-forward", "april", "--from", "march"]);
    f.ok(&["engagement", "carry-forward", "may", "--from", "april"]);
    let unresolved = f.ok(&["engagement", "sud", "may"]);
    let carried = rows(data(&unresolved), "carried");
    assert_eq!(carried.len(), 2);
    for (engagement, amount) in [("march", "-40.00 USD"), ("april", "-70.00 USD")] {
        let item = carried
            .iter()
            .find(|item| text(item.get("source").unwrap(), "engagement") == engagement)
            .unwrap();
        assert_eq!(int(item.get("source").unwrap(), "number"), 1);
        assert_eq!(text(item.get("original_effect").unwrap(), "income"), amount);
        assert_eq!(text(item.get("effect").unwrap(), "income"), "0.00 USD");
    }
    assert_eq!(
        text(
            data(&unresolved).get("iron_curtain").unwrap(),
            "liabilities"
        ),
        "110.00 USD"
    );

    let resolved = [
        "engagement",
        "carry-forward",
        "may",
        "--from",
        "april",
        "--turned-around-source",
        "march:1",
        "--corrected-source",
        "april:1",
        "--key",
        "resolved",
    ];
    let first = f.ok(&resolved);
    let sources = rows(data(&first), "turned_around_sources");
    assert_eq!(text(&sources[0], "engagement"), "march");
    assert_eq!(int(&sources[0], "number"), 1);
    let corrected_sources = rows(data(&first), "corrected_sources");
    assert_eq!(text(&corrected_sources[0], "engagement"), "april");
    assert_eq!(int(&corrected_sources[0], "number"), 1);
    let before_retry = f.head();
    let retry = f.ok(&resolved);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&retry), "control_entry"),
        text(data(&first), "control_entry")
    );
    assert_eq!(f.head(), before_retry);
    let summary = f.ok(&["engagement", "sud", "may"]);
    assert_eq!(text(data(&summary), "rollover_income"), "40.00 USD");
    assert_eq!(
        text(data(&summary).get("iron_curtain").unwrap(), "liabilities"),
        "0.00 USD"
    );
    let line = rows(data(&summary).get("rollover_lines").unwrap(), "lines")
        .iter()
        .find(|line| text(line, "code") == "net_income")
        .unwrap();
    assert_eq!(text(line, "amount"), "40.00 USD");
    let shown = f.ok(&["engagement", "show", "may"]);
    assert_eq!(rows(data(&shown), "carry_forwards").len(), 2);

    // Explicit aliases of one source cannot select it twice or contradict
    // one another. A source already resolved in May cannot be selected in June.
    for flags in [
        vec!["--turned-around", "1", "--corrected-source", "april:1"],
        vec!["--turned-around", "1", "--turned-around", "1"],
        vec!["--corrected", "1", "--corrected", "1"],
        vec![
            "--corrected-source",
            "april:1",
            "--corrected-source",
            "april:1",
        ],
        vec![
            "--turned-around-source",
            "march:1",
            "--turned-around-source",
            "march:1",
        ],
    ] {
        let mut args = vec![
            "engagement",
            "carry-forward",
            "may",
            "--from",
            "april",
            "--key",
            "invalid-alias",
        ];
        args.extend(flags);
        f.refused(&args, 2, "FA-REF-100");
    }
    f.refused(
        &[
            "engagement",
            "carry-forward",
            "june",
            "--from",
            "may",
            "--turned-around-source",
            "march:1",
            "--key",
            "already-resolved",
        ],
        3,
        "FA-REF-191",
    );
    f.ok(&["engagement", "carry-forward", "june", "--from", "may"]);
    let next = f.ok(&["engagement", "sud", "june"]);
    assert!(rows(data(&next), "carried").is_empty());
    assert_eq!(text(data(&next), "rollover_income"), "0.00 USD");

    // A later lawful revision of an ancestor can remove May's selected
    // source. Report a typed source-selection refusal with a refresh path,
    // without mislabelling the journal as corrupt or silently dropping it.
    f.ok(&[
        "engagement",
        "carry-forward",
        "april",
        "--from",
        "march",
        "--corrected",
        "1",
        "--key",
        "revised-ancestor",
    ]);
    let stale = f.refused(&["engagement", "sud", "may"], 3, "FA-REF-191");
    assert!(text(data(&stale), "fix").contains("carry-forward"));
    f.ok(&[
        "engagement",
        "carry-forward",
        "may",
        "--from",
        "april",
        "--corrected-source",
        "april:1",
        "--key",
        "refreshed-chain",
    ]);
    let refreshed = f.ok(&["engagement", "sud", "may"]);
    assert_eq!(rows(data(&refreshed), "carried").len(), 1);
    assert_eq!(text(data(&refreshed), "rollover_income"), "0.00 USD");
}

/// Plan §11.12: an engagement's findings join its index like its
/// workpapers, once each, and one filed after the documentation completion
/// is marked an addition after completion (AS 1215.16).
#[test]
fn findings_are_filed_in_the_index_once_and_marked_after_completion() {
    let f = Fixture::new();
    f.ok(OPEN);
    // Two weekend postings: jet.weekend observes each.
    f.post("saturday", "2026-03-14", "1000", "4000", "10.00");
    f.post("sunday", "2026-03-15", "1000", "4000", "20.00");
    let recorded = f.ok(&["finding", "record", "jet.weekend"]);
    let ids: Vec<String> = rows(data(&recorded), "finding_ids")
        .iter()
        .map(|id| id.as_str().expect("a finding id").to_string())
        .collect();
    assert_eq!(ids.len(), 2, "{}", recorded.render());
    let file = |id: &str| f.ok(&["engagement", "file", "FY26-audit", "--finding", id]);
    let first = file(&ids[0]);
    assert_eq!(text(&first, "event"), "engagement_finding_filed");
    assert_eq!(text(data(&first), "finding"), ids[0]);
    assert_eq!(
        data(&first).get("added_after_completion"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        data(&file(&ids[0])).get("already_recorded"),
        Some(&Json::Bool(true)),
        "the same filing retried is the recorded one"
    );
    // Planted negatives, nothing journaled: a vid that is no finding; the
    // same finding filed again under another key (its record's identity is
    // the finding's, so the other content conflicts with it).
    let none = "0".repeat(32);
    f.refused(
        &["engagement", "file", "FY26-audit", "--finding", &none],
        2,
        "FA-REF-100",
    );
    let refiled = f.refused(
        &[
            "engagement",
            "file",
            "FY26-audit",
            "--finding",
            &ids[0],
            "--key",
            "again",
        ],
        6,
        "FA-REF-032",
    );
    // The refusal names the filing; a new key cannot help, so it says none.
    assert!(
        text(data(&refiled), "message").contains("is already in engagement `FY26-audit`'s index"),
        "{}",
        refiled.render()
    );
    assert!(
        !text(data(&refiled), "fix").contains("new --key"),
        "{}",
        refiled.render()
    );
    let (status, output) = f.run(&[
        "engagement",
        "file",
        "FY26-audit",
        "--finding",
        &ids[1],
        "--document",
        &f.evidence,
    ]);
    assert_eq!(
        status,
        2,
        "one --document or one --finding: {}",
        output.render()
    );

    f.ok(&[
        "engagement",
        "complete",
        "FY26-audit",
        "--report-release",
        "2026-04-15",
        "--completion-date",
        "2026-04-30",
    ]);
    let later = file(&ids[1]);
    assert_eq!(
        data(&later).get("added_after_completion"),
        Some(&Json::Bool(true))
    );
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let findings = rows(data(&shown), "findings");
    assert_eq!(
        findings
            .iter()
            .map(|x| (
                text(x, "finding").to_string(),
                x.get("added_after_completion").cloned()
            ))
            .collect::<Vec<_>>(),
        [
            (ids[0].clone(), Some(Json::Bool(false))),
            (ids[1].clone(), Some(Json::Bool(true))),
        ]
    );
}

/// Plan §11.12 (fa-r8zg.42): an engagement holds procedure runs by their
/// certificates. A run that had nothing to test found nothing and is no
/// result: it stands in the index as `not_tested`, and the documentation is
/// not completed on it until a filing gives a registered reason.
#[test]
fn an_engagement_cannot_complete_on_an_untested_procedure_without_a_reason() {
    let f = Fixture::new();
    f.ok(OPEN);
    // Weekend cash sales. No entry names a party or a document date, and no
    // period has closed.
    f.post("saturday", "2026-03-14", "1000", "4000", "10.00");
    f.post("sunday", "2026-03-15", "1000", "4000", "20.00");
    // Certifying prints the report and then its certificate: two lines.
    let certified = |args: &[&str]| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&f.dir)
            .args(["--book", "book"])
            .args(args)
            .args(["--certify", "--json"])
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
        assert!(output.status.success(), "{args:?}: {stdout}");
        let line = json::parse(stdout.lines().last().expect("a line")).expect("robot line");
        assert_eq!(text(&line, "event"), "report_certificate", "{stdout}");
        format!("C:{}", text(data(&line), "oid"))
    };
    let run_of = |procedure: &str| certified(&["procedure", "run", procedure]);
    let weekend = run_of("jet.weekend");
    let layering = run_of("graph.party_layering");
    let cutoff = run_of("cutoff.period_boundary");
    let file = |certificate: &str, more: &[&str]| {
        let mut args = vec![
            "engagement",
            "file",
            "FY26-audit",
            "--certificate",
            certificate,
        ];
        args.extend_from_slice(more);
        f.run(&args)
    };
    let filed = |certificate: &str, more: &[&str]| {
        let (status, output) = file(certificate, more);
        assert_eq!(status, 0, "{}", output.render());
        output
    };
    let refused = |certificate: &str, more: &[&str], exit: i32, words: &str| {
        let before = f.head();
        let (status, output) = file(certificate, more);
        assert_eq!(status, exit, "{}", output.render());
        assert!(
            text(data(&output), "message").contains(words),
            "{words}: {}",
            output.render()
        );
        assert_eq!(
            f.head(),
            before + f.access_events_since(before),
            "{words}: a refused filing journals nothing"
        );
        output
    };

    // What each run says about itself is read from its certificate.
    let tested = filed(&weekend, &[]);
    assert_eq!(text(&tested, "event"), "engagement_procedure_filed");
    assert_eq!(text(data(&tested), "procedure"), "jet.weekend");
    assert_eq!(text(data(&tested), "coverage"), "tested");
    assert_eq!(data(&tested).get("reason"), Some(&Json::Null));
    let untested = filed(&layering, &[]);
    assert_eq!(text(data(&untested), "coverage"), "not_tested");
    assert_eq!(data(&untested).get("reason"), Some(&Json::Null));
    assert_eq!(
        data(&filed(&layering, &[])).get("already_recorded"),
        Some(&Json::Bool(true)),
        "the same filing retried is the recorded one"
    );

    // Planted negatives: the run filed again under another key; a
    // certificate this book does not retain; one that is no procedure run;
    // a reason for a run that tested something; an unregistered reason; a
    // reason beside a document.
    let again = refused(&weekend, &["--key", "again"], 6, "is already in engagement");
    assert_eq!(text(data(&again), "refusal_id"), "FA-REF-032");
    refused(
        &format!("C:{}", "1".repeat(64)),
        &[],
        8,
        "is not retained in this book",
    );
    let balances = certified(&["tb", "--period", "FY2026-P03"]);
    refused(&balances, &[], 2, "is of the family native");
    refused(
        &weekend,
        &["--reason", "NotApplicable"],
        2,
        "the coverage of `jet.weekend` is tested",
    );
    refused(&layering, &["--reason", "TooBusy"], 2, "`TooBusy`");
    let (status, output) = f.run(&[
        "engagement",
        "file",
        "FY26-audit",
        "--document",
        &f.evidence,
        "--reason",
        "NotApplicable",
    ]);
    assert_eq!(status, 2, "{}", output.render());

    // The engagement does not complete on the untested run. The refusal
    // names it, not the tested one, and the command that explains it.
    const COMPLETE: &[&str] = &[
        "engagement",
        "complete",
        "FY26-audit",
        "--report-release",
        "2026-04-15",
        "--completion-date",
        "2026-04-30",
    ];
    let blocked = f.refused(COMPLETE, 3, "FA-REF-190");
    let message = text(data(&blocked), "message");
    assert!(message.contains(&format!("`graph.party_layering` ({layering})")));
    assert!(!message.contains("jet.weekend"), "{message}");
    assert!(
        text(data(&blocked), "fix").contains(&format!(
            "fa engagement file FY26-audit --certificate {layering} --reason"
        )),
        "{}",
        blocked.render()
    );

    // A reason can follow the filing, or come with it.
    let explained = filed(&layering, &["--reason", "NotApplicable"]);
    assert_eq!(text(data(&explained), "reason"), "NotApplicable");
    assert_ne!(
        text(data(&explained), "control_entry"),
        text(data(&untested), "control_entry"),
        "the first filing stays as it was recorded"
    );
    refused(
        &layering,
        &["--reason", "TestedOtherwise"],
        6,
        "is already in engagement",
    );
    filed(&cutoff, &["--reason", "2"]);
    refused(&cutoff, &[], 2, "is already in engagement");
    f.ok(COMPLETE);

    // After the completion an untested run needs its reason at once, and is
    // marked an addition after completion (AS 1215.16).
    let late = run_of("jet.post_closing");
    let blocked = refused(&late, &[], 3, "`jet.post_closing`");
    assert_eq!(text(data(&blocked), "refusal_id"), "FA-REF-190");
    filed(&late, &["--reason", "TestedOtherwise"]);

    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    let index: Vec<_> = rows(data(&shown), "procedures")
        .iter()
        .map(|run| {
            (
                format!("C:{}", text(run, "certificate")),
                text(run, "coverage").to_string(),
                run.get("reason")
                    .and_then(|reason| reason.get("reason"))
                    .and_then(Json::as_str)
                    .map(str::to_string),
                run.get("added_after_completion").cloned(),
            )
        })
        .collect();
    let row = |certificate: &String, coverage: &str, reason: Option<&str>, after: bool| {
        (
            certificate.clone(),
            coverage.to_string(),
            reason.map(str::to_string),
            Some(Json::Bool(after)),
        )
    };
    assert_eq!(
        index,
        [
            row(&weekend, "tested", None, false),
            row(&layering, "not_tested", Some("NotApplicable"), false),
            row(&cutoff, "not_tested", Some("RecordsUnavailable"), false),
            row(&late, "not_tested", Some("TestedOtherwise"), true),
        ]
    );

    // The records replay with the rest of the journal.
    let verified = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args(["--book", "book", "verify", "book", "--json"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stdout)
    );
}

/// Two findings filed under one request key are two records, and each
/// stores the key its identity derives from, so an independent verifier
/// that recomputes `vid(Entry)` from the stored key (Appendix A) sees two
/// identities. The WorldCom pilot's examiner filed W-D-01's findings under
/// one step key, and its report bundle failed `fa-verify` with "duplicate
/// entry identity in the visible prefix" while the book itself verified.
#[test]
fn findings_filed_under_one_key_stay_two_identities_in_a_verified_bundle() {
    let f = Fixture::new();
    f.ok(OPEN);
    f.post("saturday", "2026-03-14", "1000", "4000", "10.00");
    f.post("sunday", "2026-03-15", "1000", "4000", "20.00");
    let recorded = f.ok(&["finding", "record", "jet.weekend"]);
    let ids: Vec<String> = rows(data(&recorded), "finding_ids")
        .iter()
        .map(|id| id.as_str().expect("a finding id").to_string())
        .collect();
    assert_eq!(ids.len(), 2, "{}", recorded.render());
    for id in &ids {
        let filed = f.ok(&[
            "engagement",
            "file",
            "FY26-audit",
            "--finding",
            id,
            "--key",
            "one-step",
        ]);
        assert_eq!(
            data(&filed).get("already_recorded"),
            Some(&Json::Bool(false)),
            "{}",
            filed.render()
        );
    }
    // Certifying prints the statement and then its certificate: two lines.
    let certified = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args(["--book", "book", "statement", "balance-sheet"])
        .args(["--for", "FY2026-P03", "--certify", "--json"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(certified.stdout).expect("utf-8 stdout");
    assert!(certified.status.success(), "{stdout}");
    let oid = stdout
        .lines()
        .map(|line| json::parse(line).expect("robot line"))
        .find(|line| text(line, "event") == "report_certificate")
        .map(|line| text(data(&line), "oid").to_string())
        .expect("a report_certificate line");
    f.ok(&["checkpoint", "create", "--grant", "witness"]);
    let produced = f.ok(&[
        "bundle",
        "produce",
        "--certificate",
        &format!("C:{oid}"),
        "--out",
        "findings.fab",
        "--receipt-out",
        "findings.receipt",
    ]);
    let key = text(data(&produced), "checkpoint_public_key");
    let key: Vec<u8> = (0..key.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&key[i..i + 2], 16).expect("hex"))
        .collect();
    let key = <[u8; 32]>::try_from(key).expect("a 32-byte key");
    let bundle = std::fs::read(f.dir.join("findings.fab")).expect("the bundle");
    let receipt = std::fs::read(f.dir.join("findings.receipt")).expect("the receipt");
    let verified = fa_verify::report::verify_report(&bundle, &[key], None, Some(&receipt));
    assert!(verified.is_ok(), "{:?}", verified.err());
}

// ---------------------------------------------------------------------------
// Recorded audit samples (bead fa-r8zg.54): `fa engagement draw` journals a
// draw before any of its items is shown, `fa sample evaluate --draw` counts
// every draw of the account, and the book alone never gives the items.

/// 32 random bytes as 64 hex digits: what an auditor keeps outside the book.
const SECRET: &str = "4f1c9a27d80e6b35c2a7194e0d5bf86a31e7c0d92b4a58f6e1c3d7092a6b4e18\n";
/// Another auditor's secret.
const OTHER_SECRET: &str = "b2e05d7c91a3f6480ec2d97b15a4f06e83c1b9d27e4a05f6c3d8b1e29a70f45c\n";

/// Six March receipts into Cash (1000), 2,700.00 USD in all: the population
/// of Cash's open items on its normal side.
fn receipts(f: &Fixture) {
    for (key, amount) in [
        ("rcpt-1", "100.00"),
        ("rcpt-2", "250.00"),
        ("rcpt-3", "50.00"),
        ("rcpt-4", "700.00"),
        ("rcpt-5", "1200.00"),
        ("rcpt-6", "400.00"),
    ] {
        f.post(key, "2026-03-10", "1000", "4000", amount);
    }
    f.write("auditor.secret", SECRET);
    f.write("other.secret", OTHER_SECRET);
}

/// `fa engagement draw <engagement> --account 1000 --method mus`, interval
/// 300.00 USD at 95%, with `extra` flags.
fn mus_draw<'a>(engagement: &'a str, seed: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "engagement",
        "draw",
        engagement,
        "--account",
        "1000",
        "--method",
        "mus",
        "--seed",
        seed,
        "--secret",
        "auditor.secret",
        "--interval",
        "300.00 USD",
        "--confidence",
        "95",
    ];
    args.extend_from_slice(extra);
    args
}

/// A sequential draw of Cash at 95%, tolerable 500.00 USD, first 8 items.
fn sequential_draw<'a>(secret: &'a str, seed: &'a str) -> Vec<&'a str> {
    vec![
        "engagement",
        "draw",
        "FY26-audit",
        "--account",
        "1000",
        "--method",
        "sequential",
        "--seed",
        seed,
        "--secret",
        secret,
        "--tolerable",
        "500.00 USD",
        "--confidence",
        "95",
        "--count",
        "8",
    ]
}

/// Every selected MUS item audited at its book value.
fn clean_mus_audit(selected: &[Json]) -> String {
    let rows: Vec<String> = selected
        .iter()
        .map(|item| {
            format!(
                r#"{{"item_id":"{}","audited":"{}"}}"#,
                text(item, "item_id"),
                text(item, "book_value")
            )
        })
        .collect();
    format!(r#"{{"items":[{}]}}"#, rows.join(","))
}

/// Sequential rows `{draw, item_id, audited}` for `items`, numbered from 1,
/// each audited at its book value.
fn clean_sequential_audit(items: &[Json]) -> String {
    let rows: Vec<String> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            format!(
                r#"{{"draw":{},"item_id":"{}","audited":"{}"}}"#,
                i + 1,
                text(item, "item_id"),
                text(item, "book_value")
            )
        })
        .collect();
    format!(r#"{{"items":[{}]}}"#, rows.join(","))
}

fn evaluate_draw<'a>(engagement: &'a str, draw: &'a str, secret: &'a str) -> Vec<&'a str> {
    vec![
        "sample",
        "evaluate",
        "--engagement",
        engagement,
        "--draw",
        draw,
        "--seed",
        "7",
        "--secret",
        secret,
        "--audited",
        "audited.json",
    ]
}

#[test]
fn every_draw_is_recorded_before_its_items_are_shown_and_evaluation_counts_them() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);

    // `fa sample` stays read-only and says that nothing counts its draw.
    let before = f.head();
    let unrecorded = f.ok(&[
        "sample",
        "mus",
        "--account",
        "1000",
        "--seed",
        "7",
        "--interval",
        "300.00 USD",
    ]);
    assert_eq!(data(&unrecorded).get("recorded"), Some(&Json::Bool(false)));
    assert_eq!(
        f.head(),
        before + f.access_events_since(before),
        "fa sample journals nothing"
    );

    // The draw: the population is read, the record journaled, and only then
    // are the items shown, from a seed that depends on the record's own
    // sequence.
    let drawn = f.ok(&mus_draw("FY26-audit", "7", &[]));
    assert_eq!(text(&drawn, "event"), "engagement_sample_drawn");
    let d = data(&drawn);
    let record = d.get("draw").expect("the draw record");
    assert_eq!(int(record, "number"), 1);
    assert_eq!(text(record, "method"), "mus");
    assert_eq!(text(record, "interval"), "300.00 USD");
    assert_eq!(int(record, "confidence_percent"), 95);
    assert_eq!(int(record, "max_tainting"), 1);
    assert!(int(record, "population_seq") < int(record, "recorded_at"));
    assert_eq!(int(d, "population_count"), 6);
    assert_eq!(text(d, "population_total"), "2700.00 USD");
    assert_ne!(
        int(d, "effective_seed"),
        7,
        "the stated seed is not the seed used"
    );
    let selected = rows(d, "selected").to_vec();
    // 700, 1,200 and 400 are at or above the interval: examined in full.
    let top: Vec<&str> = selected
        .iter()
        .filter(|item| text(item, "basis") == "top_stratum")
        .map(|item| text(item, "book_value"))
        .collect();
    assert_eq!(top.len(), 3, "{selected:?}");
    let sampled: Vec<&Json> = selected
        .iter()
        .filter(|item| text(item, "basis") == "systematic")
        .collect();
    assert!(
        !sampled.is_empty(),
        "400.00 USD below the interval gets a hit"
    );

    // An exact retry is the same draw: the same items, nothing journaled.
    let head = f.head();
    let again = f.ok(&mus_draw("FY26-audit", "7", &[]));
    assert_eq!(
        data(&again).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(data(&again).get("draw"), Some(record));
    assert_eq!(rows(data(&again), "selected"), selected.as_slice());
    assert_eq!(f.head(), head + f.access_events_since(head));

    // The engagement lists the draw exactly as it was recorded.
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    assert_eq!(rows(data(&shown), "draws"), std::slice::from_ref(record));

    // Evaluated from its record: every input shown, one draw counted.
    f.write("audited.json", &clean_mus_audit(&selected));
    let evaluated = f.ok(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    assert_eq!(text(&evaluated, "event"), "recorded_sample_evaluated");
    let e = data(&evaluated);
    assert_eq!(int(e, "effective_seed"), int(d, "effective_seed"));
    assert_eq!(text(e, "chain_commitment"), text(d, "chain_commitment"));
    let stringer = e.get("stringer").expect("a Stringer evaluation");
    assert_eq!(int(stringer, "misstatement_count"), 0);
    assert_eq!(
        text(e, "upper_misstatement_limit"),
        text(stringer, "basic_precision")
    );
    assert_eq!(e.get("sequential"), Some(&Json::Null));
    assert_eq!(rows(e, "draws_of_account").len(), 1);
    assert_eq!(text(e, "risk_bound_year"), "5.00%");
    assert_eq!(text(e, "risk_bound_all"), "5.00%");
    assert_eq!(rows(e, "assumptions").len(), 3);
    // Nothing was recorded since the draw: the head holds the same population.
    let at_head = e.get("population_at_head").expect("population_at_head");
    assert_eq!(int(at_head, "count"), 6);
    assert_eq!(at_head.get("changed_since_draw"), Some(&Json::Bool(false)));

    // A second draw is never blocked, and every evaluation counts it.
    let second = f.ok(&mus_draw("FY26-audit", "8", &[]));
    assert_eq!(int(data(&second).get("draw").unwrap(), "number"), 2);
    let counted = f.ok(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    let c = data(&counted);
    let numbers: Vec<i128> = rows(c, "draws_of_account")
        .iter()
        .map(|row| int(row, "number"))
        .collect();
    assert_eq!(numbers, [1, 2]);
    assert_eq!(text(c, "risk_bound_all"), "10.00%");
    assert!(int(c, "counted_at") >= int(data(&second).get("draw").unwrap(), "recorded_at"));

    // A sampled item wrong by more than the stated largest error disproves
    // the limit: refused, and the fix is a new draw, never a larger maximum
    // for this one.
    let wrong = &sampled[0];
    let rows_with_error: Vec<String> = selected
        .iter()
        .map(|item| {
            let audited = if text(item, "item_id") == text(wrong, "item_id") {
                "-500.00 USD"
            } else {
                text(item, "book_value")
            };
            format!(
                r#"{{"item_id":"{}","audited":"{audited}"}}"#,
                text(item, "item_id")
            )
        })
        .collect();
    f.write(
        "audited.json",
        &format!(r#"{{"items":[{}]}}"#, rows_with_error.join(",")),
    );
    let (status, refused) = f.run(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    assert_eq!(status, 8, "{}", refused.render());
    assert!(
        text(data(&refused), "fix").contains("--max-tainting"),
        "{}",
        refused.render()
    );
}

/// The mantissa of a rendered two-decimal amount, `"200.00 USD"` -> 20000.
fn cents(amount: &str) -> i128 {
    let figure = amount.split(' ').next().expect("an amount");
    figure
        .replace('.', "")
        .parse()
        .expect("a two-decimal amount")
}

/// A planned MUS draw (tolerable and expected, no interval) divides its
/// interval by the stated largest error per unit of book value, records what
/// it was planned from, and a clean audit of the larger sample passes.
#[test]
fn a_planned_draw_divides_its_interval_by_the_stated_largest_error() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    let planned = |seed: &'static str, max_tainting: &'static str| {
        f.ok(&[
            "engagement",
            "draw",
            "FY26-audit",
            "--account",
            "1000",
            "--method",
            "mus",
            "--seed",
            seed,
            "--secret",
            "auditor.secret",
            "--tolerable",
            "600.00 USD",
            "--expected",
            "0.00 USD",
            "--confidence",
            "95",
            "--max-tainting",
            max_tainting,
        ])
    };
    let one = planned("7", "1");
    let three = planned("8", "3");
    let (first, third) = (
        data(&one).get("draw").expect("draw"),
        data(&three).get("draw").expect("draw"),
    );
    for (record, stated) in [(first, 1), (third, 3)] {
        assert_eq!(int(record, "max_tainting"), stated);
        assert_eq!(text(record, "tolerable"), "600.00 USD");
        assert_eq!(text(record, "expected"), "0.00 USD");
    }
    // floor(x / 3r) * 3 <= floor(x / r) <= floor(x / 3r) * 3 + 2.
    let (wide, narrow) = (
        cents(text(first, "interval")),
        cents(text(third, "interval")),
    );
    assert!(
        narrow * 3 <= wide && wide <= narrow * 3 + 2,
        "{wide} and {narrow}"
    );
    let selected = rows(data(&three), "selected").to_vec();
    assert!(selected.len() >= rows(data(&one), "selected").len());

    f.write("audited.json", &clean_mus_audit(&selected));
    let evaluated = f.ok(&[
        "sample",
        "evaluate",
        "--engagement",
        "FY26-audit",
        "--draw",
        "2",
        "--seed",
        "8",
        "--secret",
        "auditor.secret",
        "--audited",
        "audited.json",
    ]);
    assert_eq!(text(&evaluated, "event"), "recorded_sample_evaluated");
    let stringer = data(&evaluated)
        .get("stringer")
        .expect("a Stringer evaluation");
    assert_eq!(int(stringer, "misstatement_count"), 0);

    // Outside 1..=1000 is a usage error, and nothing is drawn.
    for outside in ["0", "1001"] {
        let (status, refused) = f.run(&[
            "engagement",
            "draw",
            "FY26-audit",
            "--account",
            "1000",
            "--method",
            "mus",
            "--seed",
            "9",
            "--secret",
            "auditor.secret",
            "--tolerable",
            "600.00 USD",
            "--expected",
            "0.00 USD",
            "--confidence",
            "95",
            "--max-tainting",
            outside,
        ]);
        assert_eq!(status, 2, "{outside}: {}", refused.render());
        assert!(
            text(data(&refused), "message").contains("--max-tainting"),
            "{}",
            refused.render()
        );
    }
    assert_eq!(
        rows(data(&f.ok(&["engagement", "show", "FY26-audit"])), "draws").len(),
        2
    );
}

#[test]
fn a_changed_day_or_engagement_does_not_restart_the_count_of_draws() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    f.ok(&[
        "engagement",
        "open",
        "FY26-review",
        "--kind",
        "review",
        "--period",
        "FY2026-P03",
        "--overall",
        "500.00 USD",
        "--performance",
        "375.00 USD",
        "--clearly-trivial",
        "25.00 USD",
    ]);
    let first = f.ok(&mus_draw("FY26-audit", "7", &[]));
    // The same account, as of another day, in another engagement: a new
    // population digest and draw 1 of its engagement, but not of the account.
    let moved = f.ok(&mus_draw("FY26-review", "7", &["--as-of", "2026-03-30"]));
    let first_record = data(&first).get("draw").unwrap();
    let moved_record = data(&moved).get("draw").unwrap();
    assert_eq!(int(moved_record, "number"), 1);
    assert_eq!(text(moved_record, "as_of"), "2026-03-30");
    assert_ne!(
        text(moved_record, "population_digest"),
        text(first_record, "population_digest"),
        "the digest holds the as-of day, so it cannot be what draws are counted by"
    );
    // A draw of another account is not a draw of Cash.
    f.ok(&[
        "engagement",
        "draw",
        "FY26-audit",
        "--account",
        "4000",
        "--method",
        "mus",
        "--seed",
        "7",
        "--secret",
        "auditor.secret",
        "--interval",
        "300.00 USD",
        "--confidence",
        "90",
    ]);

    f.write(
        "audited.json",
        &clean_mus_audit(rows(data(&moved), "selected")),
    );
    let evaluated = f.ok(&evaluate_draw("FY26-review", "1", "auditor.secret"));
    let e = data(&evaluated);
    let counted: Vec<(String, i128)> = rows(e, "draws_of_account")
        .iter()
        .map(|row| (text(row, "engagement").to_string(), int(row, "number")))
        .collect();
    assert_eq!(
        counted,
        [
            ("FY26-audit".to_string(), 1),
            ("FY26-review".to_string(), 1)
        ]
    );
    assert_eq!(text(e, "risk_bound_year"), "10.00%");
    assert_eq!(text(e, "risk_bound_all"), "10.00%");
}

#[test]
fn a_population_changed_after_the_draw_is_named_and_a_record_date_does_not_move_the_year() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    let drawn = f.ok(&mus_draw("FY26-audit", "7", &[]));
    let d = data(&drawn);
    assert_eq!(int(d, "population_count"), 6);
    let selected = rows(d, "selected").to_vec();

    // A receipt recorded after the draw joins Cash's open items.
    f.post("rcpt-late", "2026-03-11", "1000", "4000", "90.00");
    // A second draw of Cash in the same engagement, its record dated in
    // another year: the drawer's --date does not take it out of FY2026,
    // where its engagement's periods are.
    f.ok(&mus_draw("FY26-audit", "8", &["--date", "2027-06-30"]));

    f.write("audited.json", &clean_mus_audit(&selected));
    let evaluated = f.ok(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    let e = data(&evaluated);
    // The evaluation speaks of the population as drawn ...
    assert_eq!(int(e, "population_count"), 6);
    assert_eq!(text(e, "population_total"), "2700.00 USD");
    // ... and says the one at the head is no longer it.
    let at_head = e.get("population_at_head").expect("population_at_head");
    assert_eq!(int(at_head, "count"), 7);
    assert_eq!(text(at_head, "total"), "2790.00 USD");
    assert_eq!(
        at_head.get("changed_since_draw"),
        Some(&Json::Bool(true)),
        "{}",
        evaluated.render()
    );
    assert_ne!(
        text(at_head, "digest"),
        text(d.get("draw").expect("draw record"), "population_digest")
    );
    assert_eq!(rows(e, "draws_of_account").len(), 2);
    assert_eq!(text(e, "risk_bound_year"), "10.00%");
    assert_eq!(text(e, "risk_bound_all"), "10.00%");
}

#[test]
fn the_draw_record_does_not_reveal_the_items_and_a_wrong_secret_is_refused() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    let mine = f.ok(&sequential_draw("auditor.secret", "7"));
    // The same stated seed with another secret: another commitment, another
    // seed used, other items. The book holds neither secret.
    let theirs = f.ok(&sequential_draw("other.secret", "7"));
    let (m, t) = (data(&mine), data(&theirs));
    let (mine_record, their_record) = (m.get("draw").unwrap(), t.get("draw").unwrap());
    assert_eq!(int(their_record, "number"), 2);
    assert_ne!(
        text(mine_record, "seed_commitment"),
        text(their_record, "seed_commitment")
    );
    assert_ne!(int(m, "effective_seed"), int(t, "effective_seed"));
    let ids = |out: &Json| -> Vec<String> {
        rows(out, "sequence")
            .iter()
            .map(|item| text(item, "item_id").to_string())
            .collect()
    };
    assert_eq!(ids(m).len(), 8);
    assert_ne!(ids(m), ids(t));

    // What the book shows of a draw: its parameters and the commitment,
    // never the seed, the seed used or an item.
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    for draw in rows(data(&shown), "draws") {
        let Json::Obj(fields) = draw else {
            panic!("a draw is an object: {}", draw.render());
        };
        for (key, _) in fields {
            assert!(
                !["seed", "effective_seed", "selected", "sequence", "secret"]
                    .contains(&key.as_str()),
                "the record shows `{key}`"
            );
        }
    }

    // Evaluation opens the commitment: the other secret, or the right secret
    // with another seed, is refused before any audited value is read.
    f.write("audited.json", &clean_sequential_audit(rows(m, "sequence")));
    let (status, wrong) = f.run(&evaluate_draw("FY26-audit", "1", "other.secret"));
    assert_eq!(status, 8, "{}", wrong.render());
    assert!(
        text(data(&wrong), "message").contains("do not open"),
        "{}",
        wrong.render()
    );
    let mut other_seed = evaluate_draw("FY26-audit", "1", "auditor.secret");
    other_seed[7] = "8";
    let (status, wrong) = f.run(&other_seed);
    assert_eq!(status, 8, "{}", wrong.render());
    f.write("short.secret", &SECRET[..63]);
    let (status, short) = f.run(&evaluate_draw("FY26-audit", "1", "short.secret"));
    assert_eq!(status, 2, "{}", short.render());
    assert!(text(data(&short), "fix").contains("openssl rand -hex 32"));
    // One byte repeated 32 times is no secret: such a draw is refused and
    // records nothing.
    for weak in ["0".repeat(64), "F".repeat(64)] {
        f.write("weak.secret", &weak);
        let (status, refused) = f.run(&sequential_draw("weak.secret", "7"));
        assert_eq!(status, 2, "{}", refused.render());
        assert!(
            text(data(&refused), "message").contains("repeats one byte"),
            "{}",
            refused.render()
        );
    }
    let shown = f.ok(&["engagement", "show", "FY26-audit"]);
    assert_eq!(rows(data(&shown), "draws").len(), 2);
    // A draw's flag on another subcommand is refused, not ignored, and the
    // refusal names the subcommand it belongs to. The registry's check
    // (c6104bc22) is the only one: fa engagement keeps no list of its own
    // (fa-w3am), so every flag only a draw takes is pinned here.
    for flag in [
        "--account",
        "--method",
        "--seed",
        "--secret",
        "--interval",
        "--tolerable",
        "--expected",
        "--confidence",
        "--max-tainting",
        "--as-of",
        "--count",
    ] {
        let (status, stray) = f.run(&["engagement", "show", "FY26-audit", flag, "7"]);
        assert_eq!(status, 2, "{flag}: {}", stray.render());
        let said =
            format!("{flag} is not a flag of `fa engagement show`; it belongs to engagement draw");
        assert!(
            text(data(&stray), "message").contains(&said),
            "{}",
            stray.render()
        );
    }
    // The right file opens it.
    let opened = f.ok(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    assert_eq!(
        int(data(&opened), "effective_seed"),
        int(m, "effective_seed")
    );
}

/// An understated item is listed apart and raises nothing; an item that
/// cannot be audited counts as wrong by the stated maximum.
#[test]
fn a_sequential_evaluation_lists_an_understatement_and_counts_an_unauditable_item_in_full() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    let drawn = f.ok(&sequential_draw("auditor.secret", "7"));
    let items = rows(data(&drawn), "sequence").to_vec();
    let under = text(&items[0], "item_id").to_string();
    let lost = items
        .iter()
        .map(|item| text(item, "item_id"))
        .find(|id| *id != under)
        .expect("two different items in eight draws")
        .to_string();
    let audit: Vec<String> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let id = text(item, "item_id");
            let value = if id == lost {
                r#""unauditable":"the deposit slip is missing""#.to_string()
            } else if id == under {
                let more = cents(text(item, "book_value")) + 1_000;
                format!(r#""audited":"{}.{:02} USD""#, more / 100, more % 100)
            } else {
                format!(r#""audited":"{}""#, text(item, "book_value"))
            };
            format!(r#"{{"draw":{},"item_id":"{id}",{value}}}"#, i + 1)
        })
        .collect();
    f.write(
        "audited.json",
        &format!(r#"{{"items":[{}]}}"#, audit.join(",")),
    );
    let evaluated = f.ok(&evaluate_draw("FY26-audit", "1", "auditor.secret"));
    let seq = data(&evaluated)
        .get("sequential")
        .expect("a sequential evaluation");
    assert_eq!(seq.get("has_unauditable_items"), Some(&Json::Bool(true)));
    let understated = rows(seq, "understatements");
    let times = items
        .iter()
        .filter(|item| text(item, "item_id") == under)
        .count();
    assert_eq!(understated.len(), times, "{}", seq.render());
    for row in understated {
        assert_eq!(text(row, "item_id"), under);
        assert_eq!(text(row, "understatement"), "10.00 USD");
    }
    for step in rows(seq, "steps") {
        let id = text(step, "item_id");
        if id == lost {
            assert_eq!(step.get("unauditable"), Some(&Json::Bool(true)));
            assert_eq!(text(step, "tainting"), "1/1");
        } else {
            assert_eq!(step.get("unauditable"), Some(&Json::Bool(false)));
            assert!(text(step, "tainting").starts_with("0/"), "{id}");
        }
    }
}

#[test]
fn a_sequential_evaluation_refuses_a_fixed_interval_draw_and_another_confidence() {
    let f = Fixture::new();
    receipts(&f);
    f.ok(OPEN);
    let fixed = f.ok(&mus_draw("FY26-audit", "7", &[]));
    let sequential = f.ok(&sequential_draw("auditor.secret", "7"));
    let s = data(&sequential);
    assert_eq!(int(s.get("draw").unwrap(), "number"), 2);
    assert_eq!(s.get("selected"), Some(&Json::Null));
    let items = rows(s, "sequence").to_vec();
    assert_eq!(items.len(), 8);

    // Every shown item audited clean: the betting test's log per item and
    // the next items to audit.
    f.write("audited.json", &clean_sequential_audit(&items));
    let mut args = evaluate_draw("FY26-audit", "2", "auditor.secret");
    args.extend(["--count", "3"]);
    let evaluated = f.ok(&args);
    let e = data(&evaluated);
    assert_eq!(e.get("stringer"), Some(&Json::Null));
    let seq = e.get("sequential").expect("a sequential evaluation");
    assert_eq!(text(seq, "tolerable"), "500.00 USD");
    assert_eq!(int(seq, "draws_evaluated"), 8);
    assert_eq!(rows(seq, "capitals_e18").len(), 10);
    let steps = rows(seq, "steps");
    assert_eq!(steps.len(), 8);
    for (i, step) in steps.iter().enumerate() {
        assert_eq!(int(step, "draw"), i as i128 + 1);
        assert_eq!(text(step, "item_id"), text(&items[i], "item_id"));
        assert_eq!(rows(step, "capitals_e18").len(), 10);
    }
    let next = rows(seq, "next_items");
    assert_eq!(next.len(), 3);
    assert_eq!(int(&next[0], "draw"), 9);
    assert_eq!(rows(e, "draws_of_account").len(), 2);

    // Another confidence is refused: the draw is evaluated at its own.
    let mut other = evaluate_draw("FY26-audit", "2", "auditor.secret");
    other.extend(["--confidence", "90"]);
    let (status, refused) = f.run(&other);
    assert_eq!(status, 2, "{}", refused.render());
    assert!(
        text(data(&refused), "message").contains("recorded at 95% confidence"),
        "{}",
        refused.render()
    );

    // The fixed-interval draw's items are not draws of the sequential one:
    // they are spaced at the interval and not independent. One that is not
    // the sequential draw 1 goes first, so the rows are another sample's
    // and never, by chance, this one's in the same order.
    let mut fixed_items = rows(data(&fixed), "selected").to_vec();
    let other = fixed_items
        .iter()
        .position(|item| text(item, "item_id") != text(&items[0], "item_id"))
        .expect("an MUS item that is not the sequential draw 1");
    fixed_items.swap(0, other);
    f.write("audited.json", &clean_sequential_audit(&fixed_items));
    let (status, refused) = f.run(&evaluate_draw("FY26-audit", "2", "auditor.secret"));
    assert_eq!(status, 8, "{}", refused.render());
    assert!(
        text(data(&refused), "message").contains("another sample"),
        "{}",
        refused.render()
    );

    // A gap in the draws is refused by name.
    let gapped: Vec<String> = items
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(i, item)| {
            format!(
                r#"{{"draw":{},"item_id":"{}","audited":"{}"}}"#,
                i + 1,
                text(item, "item_id"),
                text(item, "book_value")
            )
        })
        .collect();
    f.write(
        "audited.json",
        &format!(r#"{{"items":[{}]}}"#, gapped.join(",")),
    );
    let (status, refused) = f.run(&evaluate_draw("FY26-audit", "2", "auditor.secret"));
    assert_eq!(status, 2, "{}", refused.render());
}
