//! fa-v0m2 (with fa-6l8g): the corrected party attribution survives the
//! public workflow. A real book built through the `fa` binary pays two
//! creditors' bills, A's 100.00 and B's 200.00, in one batched payment, and
//! takes two investors' subscriptions, A's 100.00 and B's 200.00, in one
//! batched receipt. `fa procedure run` and `fa finding record`, retained and
//! listed back, report exactly 100.00 and 200.00 to each, and a pool of 90.00
//! is shared 30.00/60.00. Version 2 of these procedures gave every party the
//! whole 300.00. The expected values are literals from the economic history.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match value.get(key).expect(key) {
        Json::Int(value) => *value,
        other => panic!("{key} is not an integer: {other:?}"),
    }
}

/// Runs `fa --book <book> <args> --json`; every line is checked against the
/// verb registry. Returns the exit code and the single envelope.
fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let (code, mut events) = run_events(book, args);
    assert_eq!(events.len(), 1, "{args:?}: {events:?}");
    (code, events.pop().unwrap())
}

fn run_events(book: &Path, args: &[&str]) -> (i32, Vec<Json>) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let registry = fa_cli::verbs::registry().unwrap();
    assert!(!stdout.is_empty(), "{args:?}: {stderr}");
    let events = stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error}\n{stdout}\n{stderr}"));
            json::parse(line).unwrap()
        })
        .collect();
    (output.status.code().unwrap_or(-1), events)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, out) = run(book, args);
    assert_eq!(code, 0, "{args:?}: {}", out.render());
    out
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-forensic-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            if std::fs::create_dir(&dir).is_ok() {
                break dir;
            }
        };
        let book = dir.join("book");
        ok(&book, &["book", "create", "--name", "Forensic semantics"]);
        let f = Self {
            dir,
            book,
            evidence: String::new(),
        };
        let chart = f.file(
            "chart.json",
            r#"{"accounts":[
{"code":"1000","name":"Operating cash","type":"Asset","unit":"USD","roles":["cash"]},
{"code":"2000","name":"Accounts payable","type":"Liability","unit":"USD"},
{"code":"3000","name":"Investor capital","type":"Equity","unit":"USD"},
{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
{"code":"7000","name":"Utilities","type":"Expense","unit":"USD"}]}"#,
        );
        ok(&f.book, &["chart", "import", &chart]);
        ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
        for period in ["FY2026-P01", "FY2026-P02", "FY2026-P04"] {
            ok(&f.book, &["period", "open", period]);
        }
        let source = f.file("support.txt", "Bills, payment and subscriptions.");
        let added = ok(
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
        for (code, kind) in [
            ("VEND-A", "Vendor"),
            ("VEND-B", "Vendor"),
            ("INV-A", "Counterparty"),
            ("INV-B", "Counterparty"),
        ] {
            let party = f.file(
                &format!("{code}.json"),
                &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{code}"}}"#),
            );
            ok(&f.book, &["party", "add", &party]);
        }
        Self {
            evidence: text(data(&added), "oid").into(),
            ..f
        }
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    /// Posts `legs` (each `(side, account, amount, party)`) on `date`.
    fn post(&self, key: &str, date: &str, legs: &[(&str, &str, &str, Option<&str>)]) {
        let (code, out) = self.try_post(key, date, legs, "");
        assert_eq!(code, 0, "{key}: {}", out.render());
    }

    /// Posts `legs` on `date` with `extra` (more intent fields, as JSON
    /// members without braces) and returns the exit code and envelope.
    fn try_post(
        &self,
        key: &str,
        date: &str,
        legs: &[(&str, &str, &str, Option<&str>)],
        extra: &str,
    ) -> (i32, Json) {
        let legs: Vec<String> = legs
            .iter()
            .map(|(side, account, amount, party)| {
                let party = party.map_or_else(String::new, |p| format!(r#","party":"{p}""#));
                format!(
                    r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD"{party}}}"#
                )
            })
            .collect();
        let extra = if extra.is_empty() {
            String::new()
        } else {
            format!(",{extra}")
        };
        let intent = self.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{}]{extra}}}"#,
                legs.join(",")
            ),
        );
        run(
            &self.book,
            &["post", "--intent", &intent, "--evidence", &self.evidence],
        )
    }
}

/// `"obligation_maturity"` declaring one contractual installment on leg 1.
fn due(on: &str, amount: &str) -> String {
    format!(
        r#""obligation_maturity":[{{"ordinal":1,"status":"contractual","installments":[{{"due_date":"{on}","amount":"{amount} USD"}}]}}]"#
    )
}

fn check_signed_liquidity(f: &Fixture, paths: &[Json]) {
    let mut runs = Vec::new();
    for (version, param) in [
        ("solvency.cash_flow_test@6", "horizon_days=30"),
        ("solvency.cash_flow_test@7", "same_day_order=2"),
    ] {
        let certificate = f.dir.join(format!("{version}.cert"));
        let (code, events) = run_events(
            &f.book,
            &[
                "procedure",
                "run",
                version,
                "--effective-through",
                "2026-04-30",
                "--param",
                param,
                "--certificate-out",
                certificate.to_str().unwrap(),
            ],
        );
        assert_eq!(code, 0, "{events:?}");
        assert_eq!(events.len(), 2);
        let result = rows(data(&events[0]), "liquidity_envelopes");
        if version.ends_with("@6") {
            assert_eq!(result, paths);
        } else {
            assert_eq!(result.len(), 1);
            assert_eq!(text(&result[0], "ordering"), "end_of_day_net");
            assert_eq!(text(&result[0], "peak_deficit_mantissa"), "5000");
            assert_ne!(
                text(&result[0], "certificate_digest"),
                text(&paths[0], "certificate_digest")
            );
            let query = ok(
                &f.book,
                &[
                    "query",
                    "CALL fa.solvency('cash_flow_test@7', {horizon_days: 30, same_day_order: 2}) EFFECTIVE AT '2026-04-30'",
                ],
            );
            assert_eq!(rows(data(&query), "liquidity_envelopes"), result);
        }
        runs.push((certificate, events));
    }
    // An intervening posting must not leak into a historical replay.
    f.post(
        "later-capital",
        "2026-04-25",
        &[
            ("debit", "1000", "200.00", None),
            ("credit", "3000", "200.00", None),
        ],
    );
    let checkpoint = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let key = text(data(&checkpoint), "public_key");
    for (certificate, events) in runs {
        let file = certificate.to_str().unwrap();
        let replayed = ok(&f.book, &["replay", file]);
        assert_eq!(data(&replayed), data(&events[0]));
        let bundle = certificate.with_extension("fab");
        let receipt = certificate.with_extension("receipt");
        ok(
            &f.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                file,
                "--out",
                bundle.to_str().unwrap(),
                "--receipt-out",
                receipt.to_str().unwrap(),
            ],
        );
        let recipient = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .arg("report")
            .arg(&bundle)
            .args(["--key", key, "--receipt"])
            .arg(&receipt)
            .arg("--json")
            .output()
            .unwrap();
        let stdout = std::str::from_utf8(&recipient.stdout).unwrap();
        assert_eq!(recipient.status.code(), Some(0), "{stdout}");
        let result = json::parse(stdout).unwrap();
        let independent = rows(&result, "checks")
            .iter()
            .find_map(|check| check.get("detail")?.get("liquidity_envelopes")?.as_arr())
            .expect("the independent report verifier publishes the reconstructed paths");
        assert_eq!(independent, rows(data(&events[0]), "liquidity_envelopes"));
        let oid = text(&paths[0], "triggering_obligation_oid");
        let due = fa_time::DateDay::from_ymd(2026, 5, 15).unwrap().0;
        let verify_pin = |pin: &str| {
            Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
                .arg("report")
                .arg(&bundle)
                .args(["--key", key, "--receipt"])
                .arg(&receipt)
                .args(["--pin-maturity", pin, "--json"])
                .output()
                .unwrap()
        };
        let matched = verify_pin(&format!("{oid}:{due}"));
        assert_eq!(matched.status.code(), Some(0));
        assert!(
            String::from_utf8(matched.stdout)
                .unwrap()
                .contains("solvency_maturities")
        );
        let changed = verify_pin(&format!("{oid}:{}", due + 1));
        let diagnostic = String::from_utf8(changed.stdout).unwrap();
        assert_eq!(changed.status.code(), Some(8), "{diagnostic}");
        assert!(diagnostic.contains("solvency_maturity_tamper"));
        assert!(diagnostic.contains(&format!("obligation_oid={oid}")));
        assert!(diagnostic.contains(&format!(
            "headroom_delta=-15000 headroom_from_day={due} headroom_through_day={due}"
        )));
        let missing = verify_pin(&format!("{}:{due}", "00".repeat(32)));
        assert_eq!(missing.status.code(), Some(8));
        assert!(
            String::from_utf8(missing.stdout)
                .unwrap()
                .contains("absent")
        );
        assert_eq!(verify_pin("invalid").status.code(), Some(2));
        // Reconstruct the ID from the journal coordinates, independent of
        // the producer's obligation OID. The report remains signed and intact.
        let entry = text(&paths[0], "triggering_entry");
        let unit = integer(&paths[0], "unit");
        let verify_installment = |day, entity: &str, unpaid| {
            Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
                .arg("report")
                .arg(&bundle)
                .args(["--key", key, "--receipt"])
                .arg(&receipt)
                .arg("--pin-installment")
                .arg(format!("{entry}:1:{day}:{unit}:{entity}:{unpaid}"))
                .arg("--json")
                .output()
                .unwrap()
        };
        let paid = verify_installment(due, "-", 15_000);
        assert_eq!(paid.status.code(), Some(0), "{paid:?}");
        let altered = verify_installment(due, "-", 14_999);
        let detail = String::from_utf8(altered.stdout).unwrap();
        assert_eq!(altered.status.code(), Some(8), "{detail}");
        assert!(detail.contains("solvency_installment_amount"));
        assert!(detail.contains(&format!("obligation_oid={oid}")));
        assert!(detail.contains("expected_unpaid=14999 observed_unpaid=15000 headroom_delta=-1"));
        let other = verify_installment(due, &"01".repeat(16), 15_000);
        assert_eq!(other.status.code(), Some(8));
        assert!(
            String::from_utf8(other.stdout)
                .unwrap()
                .contains("solvency_installment_scope")
        );
        let moved = verify_installment(due + 1, "-", 15_000);
        assert_eq!(moved.status.code(), Some(8));
        assert!(String::from_utf8(moved.stdout).unwrap().contains("absent"));
    }
}

/// `(second word of the narrative, statistic value)` of each finding, sorted:
/// "creditor VEND-A (...", "investor INV-A: ...".
fn margins(findings: &[Json]) -> Vec<(String, i128)> {
    let mut out: Vec<(String, i128)> = findings
        .iter()
        .map(|f| {
            let who = text(f, "narrative")
                .split_whitespace()
                .nth(1)
                .unwrap()
                .trim_end_matches(':')
                .to_string();
            let statistic = f.get("statistic").expect("statistic");
            (who, integer(statistic, "value"))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn principal_transfers_survive_native_roles_posting_and_retained_findings() {
    let f = Fixture::new();
    let parties = ok(&f.book, &["party", "list"]);
    let book_id = fa_model::Id128(
        u128::from_str_radix(text(&parties, "book"), 16)
            .unwrap()
            .to_be_bytes(),
    );
    for party in rows(data(&parties), "parties") {
        let code = text(party, "code");
        assert_eq!(integer(party, "dimension_id"), 12);
        assert_eq!(
            text(party, "dimension_value_vid"),
            format!("{:032x}", fa_model::party_value_vid(book_id, code).0)
        );
        assert_ne!(text(party, "vid"), text(party, "dimension_value_vid"));
    }
    let chart = f.file(
        "transfer-chart.json",
        r#"{"accounts":[
{"code":"4000","name":"Principal transfer clearing","type":"Liability","unit":"USD","roles":["investor_transfer"]},
{"code":"5000","name":"Unmarked fee income","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&f.book, &["chart", "import", &chart]);
    f.post(
        "a-cash-subscription",
        "2026-01-10",
        &[
            ("debit", "1000", "100.00", None),
            ("credit", "3000", "100.00", Some("INV-A")),
        ],
    );
    // Each invocation reopens the persistent book. The two one-sided
    // postings are the shape of the published BLMIS account transfers:
    // credited principal crosses a declared clearing account, not cash.
    f.post(
        "a-principal-out",
        "2026-02-01",
        &[
            ("debit", "3000", "40.00", Some("INV-A")),
            ("credit", "4000", "40.00", None),
        ],
    );
    f.post(
        "b-principal-in",
        "2026-02-01",
        &[
            ("debit", "4000", "40.00", None),
            ("credit", "3000", "40.00", Some("INV-B")),
        ],
    );
    let transferred = ok(&f.book, &["procedure", "run", "ponzi.net_investment"]);
    assert_eq!(integer(data(&transferred), "version"), 5);
    assert_eq!(
        margins(rows(data(&transferred), "findings")),
        vec![("INV-A".to_string(), 6_000), ("INV-B".to_string(), 4_000)],
        "{}",
        transferred.render()
    );
    for finding in rows(data(&transferred), "findings") {
        let narrative = text(finding, "narrative");
        if narrative.starts_with("investor INV-B ") {
            assert!(narrative.contains("cash_in=0, cash_out=0"), "{narrative}");
            assert!(narrative.contains("transfer_in=4000"), "{narrative}");
        }
    }

    // The other supported shape moves principal directly between two
    // explicitly named investor-capital legs in one balanced entry.
    f.post(
        "a-to-b-direct-principal",
        "2026-02-02",
        &[
            ("debit", "3000", "10.00", Some("INV-A")),
            ("credit", "3000", "10.00", Some("INV-B")),
        ],
    );
    // A cash-free fee has neither a transfer-role contra nor a second
    // investor. Its journal balance alone must not fabricate a transfer.
    f.post(
        "ordinary-fee-is-not-principal-transfer",
        "2026-02-03",
        &[
            ("debit", "3000", "5.00", Some("INV-A")),
            ("credit", "5000", "5.00", None),
        ],
    );
    let recorded = ok(&f.book, &["finding", "record", "ponzi.net_investment"]);
    let certificate = text(data(&recorded), "certificate").to_string();
    assert_eq!(integer(data(&recorded), "finding_count"), 2);
    let listed = ok(
        &f.book,
        &[
            "finding",
            "list",
            "--certificate",
            &format!("C:{certificate}"),
        ],
    );
    let retained: Vec<Json> = rows(data(&listed), "findings")
        .iter()
        .map(|row| row.get("finding").expect("finding").clone())
        .collect();
    assert_eq!(
        margins(&retained),
        vec![("INV-A".to_string(), 5_000), ("INV-B".to_string(), 5_000)],
        "{}",
        listed.render()
    );

    // The transfer rule is specific to the net-investment procedure.
    // Distribution v4 still uses its original cash contribution population.
    let distribution = ok(
        &f.book,
        &[
            "procedure",
            "run",
            "distribution.pro_rata",
            "--param",
            "distributable_pool=9000",
        ],
    );
    assert_eq!(integer(data(&distribution), "version"), 4);
    assert_eq!(
        margins(rows(data(&distribution), "findings")),
        vec![("INV-A".to_string(), 9_000)],
        "{}",
        distribution.render()
    );
}

#[test]
fn creditor_and_investor_margins_survive_public_workflow() {
    let f = Fixture::new();
    f.post(
        "subscriptions",
        "2026-01-10",
        &[
            ("debit", "1000", "300.00", None),
            ("credit", "3000", "100.00", Some("INV-A")),
            ("credit", "3000", "200.00", Some("INV-B")),
        ],
    );
    f.post(
        "bill-a",
        "2026-02-01",
        &[
            ("debit", "6000", "100.00", Some("VEND-A")),
            ("credit", "2000", "100.00", Some("VEND-A")),
        ],
    );
    f.post(
        "bill-b",
        "2026-02-20",
        &[
            ("debit", "7000", "200.00", Some("VEND-B")),
            ("credit", "2000", "200.00", Some("VEND-B")),
        ],
    );
    f.post(
        "batched-payment",
        "2026-04-15",
        &[
            ("debit", "2000", "100.00", Some("VEND-A")),
            ("debit", "2000", "200.00", Some("VEND-B")),
            ("credit", "1000", "300.00", None),
        ],
    );

    // Preferences: each creditor's own 100.00 and 200.00, both outside the
    // contemporaneous window and with no later new value.
    let run_out = ok(
        &f.book,
        &[
            "procedure",
            "run",
            "lookback.preferences",
            "--effective-through",
            "2026-04-30",
        ],
    );
    let run_data = data(&run_out);
    assert_eq!(integer(run_data, "version"), 4);
    let expected = vec![
        ("VEND-A".to_string(), 10_000),
        ("VEND-B".to_string(), 20_000),
    ];
    assert_eq!(
        margins(rows(run_data, "findings")),
        expected,
        "{}",
        run_out.render()
    );

    // The same margins retained: a recorded run, listed back from the book.
    let recorded = ok(
        &f.book,
        &[
            "finding",
            "record",
            "lookback.preferences",
            "--effective-through",
            "2026-04-30",
        ],
    );
    let certificate = text(data(&recorded), "certificate").to_string();
    assert_eq!(integer(data(&recorded), "finding_count"), 2);
    let listed = ok(
        &f.book,
        &[
            "finding",
            "list",
            "--certificate",
            &format!("C:{certificate}"),
        ],
    );
    let retained: Vec<Json> = rows(data(&listed), "findings")
        .iter()
        .map(|row| row.get("finding").expect("finding").clone())
        .collect();
    assert_eq!(margins(&retained), expected, "{}", listed.render());

    // Net equity: each investor's own subscription.
    let ponzi = ok(&f.book, &["procedure", "run", "ponzi.net_investment"]);
    assert_eq!(
        margins(rows(data(&ponzi), "findings")),
        vec![("INV-A".to_string(), 10_000), ("INV-B".to_string(), 20_000)],
        "{}",
        ponzi.render()
    );

    // A pool of 90.00 shared by claims of 100.00 and 200.00: 30.00 and 60.00.
    let pro_rata = ok(
        &f.book,
        &[
            "procedure",
            "run",
            "distribution.pro_rata",
            "--param",
            "distributable_pool=9000",
        ],
    );
    assert_eq!(
        margins(rows(data(&pro_rata), "findings")),
        vec![("INV-A".to_string(), 3_000), ("INV-B".to_string(), 6_000)],
        "{}",
        pro_rata.render()
    );

    // Solvency maturity & valuation workflow on a fresh book (`fa-5dpd`, `fa-8j3g`, `fa-v0m2`):
    // 1. Balance-sheet solvency with contra-assets (1510 Equipment +100.00, 1590 Accumulated
    //    Depreciation -80.00 -> net assets 20.00 vs 2000 Liabilities 50.00 -> deficit 30.00),
    //    historical RegisterEquals non-override, and explicit dated valuation adjustment
    //    (+22.00 USD on 1510 effective 2026-04-30 -> valued assets 42.00 vs 50.00 -> deficit 8.00).
    // 2. Cash-flow solvency with authenticated obligation maturity (`obligation_maturity`):
    //    cash 100.00 at 2026-04-30, long-term debt 1000.00 booked 2026-01-01 due 2026-12-31
    //    plus short-term debts 40.00 (due 2026-05-15), 35.00 (due 2026-05-30), and 50.00
    //    (due 2026-05-31): 0 findings at 30 days (75.00 <= 100.00) and 25.00 shortfall at 31 days.
    let s = Fixture::new();
    let sol_chart = s.file(
        "sol_chart.json",
        r#"{"accounts":[
{"code":"1510","name":"Equipment","type":"Asset","unit":"USD"},
{"code":"1590","name":"Accumulated depreciation","type":"Asset","normal_balance":"credit","unit":"USD"}]}"#,
    );
    ok(&s.book, &["chart", "import", &sol_chart]);

    // Fund 100.00 cash on Jan 1 against 1000.00 long-term AP (due 2026-12-31) and 900.00 rent.
    let long_debt = s.file(
        "long-debt.json",
        r#"{"effective_date":"2026-01-10","idempotency_key":"long-debt","legs":[
{"side":"debit","account":"1000","amount":"100.00 USD"},
{"side":"debit","account":"6000","amount":"900.00 USD"},
{"side":"credit","account":"2000","amount":"1000.00 USD"}
],"obligation_maturity":[{"ordinal":2,"status":"contractual","installments":[{"due_date":"2026-12-31","amount":"1000.00 USD"}]}]}"#,
    );
    ok(
        &s.book,
        &["post", "--intent", &long_debt, "--evidence", &s.evidence],
    );

    // At 2026-04-30 with horizon_days=30, the 1000.00 debt due 2026-12-31 is deferred -> 0 findings.
    let cf_long_only = ok(
        &s.book,
        &[
            "procedure",
            "run",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-04-30",
            "--param",
            "horizon_days=30",
        ],
    );
    assert_eq!(integer(data(&cf_long_only), "finding_count"), 0);

    // Add inside-horizon and boundary obligations: 40.00 due May 15, 35.00 due May 30, 50.00 due May 31.
    for (key, due, amt) in [
        ("short-may15", "2026-05-15", "40.00 USD"),
        ("short-may30", "2026-05-30", "35.00 USD"),
        ("short-may31", "2026-05-31", "50.00 USD"),
    ] {
        let doc = s.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-04-10","idempotency_key":"{key}","legs":[
{{"side":"debit","account":"6000","amount":"{amt}"}},
{{"side":"credit","account":"2000","amount":"{amt}"}}
],"obligation_maturity":[{{"ordinal":1,"status":"contractual","installments":[{{"due_date":"{due}","amount":"{amt}"}}]}}]}}"#
            ),
        );
        ok(
            &s.book,
            &["post", "--intent", &doc, "--evidence", &s.evidence],
        );
    }

    // 30-day horizon (through May 30): 40.00 + 35.00 = 75.00 <= 100.00 cash -> 0 findings.
    let cf_30 = ok(
        &s.book,
        &[
            "procedure",
            "run",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-04-30",
            "--param",
            "horizon_days=30",
        ],
    );
    assert_eq!(integer(data(&cf_30), "finding_count"), 0);

    // 31-day horizon (through May 31): 75.00 + 50.00 = 125.00 > 100.00 cash -> 25.00 (2,500) shortfall.
    let cf_31 = ok(
        &s.book,
        &[
            "procedure",
            "run",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-04-30",
            "--param",
            "horizon_days=31",
        ],
    );
    assert_eq!(integer(data(&cf_31), "finding_count"), 1);
    let cf_finding = &rows(data(&cf_31), "findings")[0];
    assert_eq!(
        integer(cf_finding.get("statistic").unwrap(), "value"),
        2_500
    );

    // Record and replay the 31-day cash-flow solvency certificate.
    let cf_rec = ok(
        &s.book,
        &[
            "finding",
            "record",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-04-30",
            "--param",
            "horizon_days=31",
        ],
    );
    let cf_cert = text(data(&cf_rec), "certificate").to_string();
    let cf_replayed = ok(&s.book, &["replay", &format!("C:{cf_cert}")]);
    assert_eq!(data(&cf_replayed), data(&cf_31));

    // Balance-sheet solvency with contra-assets and explicit valuation adjustment on a dedicated book.
    let b = Fixture::new();
    let bs_chart = b.file(
        "bs_chart.json",
        r#"{"accounts":[
{"code":"1510","name":"Equipment","type":"Asset","unit":"USD"},
{"code":"1590","name":"Accumulated depreciation","type":"Asset","normal_balance":"credit","unit":"USD"}]}"#,
    );
    ok(&b.book, &["chart", "import", &bs_chart]);
    b.post(
        "equip-fund",
        "2026-04-01",
        &[
            ("debit", "1510", "100.00", None),
            ("credit", "2000", "50.00", None),
            ("credit", "3000", "50.00", None),
        ],
    );
    b.post(
        "equip-dep",
        "2026-04-15",
        &[
            ("debit", "6000", "80.00", None),
            ("credit", "1590", "80.00", None),
        ],
    );
    let bs_book = ok(
        &b.book,
        &[
            "procedure",
            "run",
            "solvency.balance_sheet_test",
            "--effective-through",
            "2026-04-30",
        ],
    );
    assert_eq!(integer(data(&bs_book), "finding_count"), 1);
    assert_eq!(
        integer(
            rows(data(&bs_book), "findings")[0]
                .get("statistic")
                .unwrap(),
            "value"
        ),
        3_000
    );

    // Post an entry carrying an authenticated valuation adjustment (+22.00 USD on 1510 at 2026-04-30).
    let val_entry = b.file(
        "val-entry.json",
        r#"{"effective_date":"2026-04-20","idempotency_key":"val-entry","legs":[
{"side":"debit","account":"6000","amount":"1.00 USD"},
{"side":"credit","account":"3000","amount":"1.00 USD"}
],"valuation_adjustments":[{"valuation_id":"VAL-EQUIP-2026Q2","account":"1510","basis_law":"signed_delta","effective_date":"2026-04-30","amount":"22.00 USD"}]}"#,
    );
    ok(
        &b.book,
        &["post", "--intent", &val_entry, "--evidence", &b.evidence],
    );
    let bs_valued = ok(
        &b.book,
        &[
            "procedure",
            "run",
            "solvency.balance_sheet_test",
            "--effective-through",
            "2026-04-30",
        ],
    );
    assert_eq!(integer(data(&bs_valued), "finding_count"), 1);
    let bs_val_finding = &rows(data(&bs_valued), "findings")[0];
    assert_eq!(
        integer(bs_val_finding.get("statistic").unwrap(), "value"),
        800,
        "net book assets 20.00 + valuation delta 22.00 = 42.00 vs 50.00 debt -> 8.00 deficit"
    );
    assert!(
        text(bs_val_finding, "narrative")
            .contains("VAL-EQUIP-2026Q2:signed_delta:exact_as_of(2026-04-30)")
    );
}

/// fa-5dpd through the public workflow (fa-v0m2's solvency companion). An
/// obligation's maturity, declared with the entry that books it by `fa post`
/// (extension 33), decides whether `solvency.cash_flow_test` counts it; its
/// booking date does not. Cash is 100.00 at Apr 30. A 1,000.00 debt booked
/// Jan 15 is due Dec 31 and a 150.00 debt booked Apr 1 is due May 15, so
/// over the default 30-day horizon only the 150.00 matures: 50.00 short.
/// The same history with the 1,000.00 due May 20 is 1,050.00 short. Planted
/// negatives: a debt booked without terms leaves the schedule incomplete and
/// the test refuses; explicit receivable terms on a credit leg, or installments
/// that do not total the leg, are refused at `fa post`. General v2 debit terms
/// are admitted but contribute no liability to the cash-flow test.
#[test]
fn obligation_maturity_declared_at_posting_decides_cash_flow_solvency() {
    let book_with = |long_due: &str, short_terms: bool, debit_terms: bool| {
        let f = Fixture::new();
        f.post(
            "capital",
            "2026-01-10",
            &[
                ("debit", "1000", "100.00", None),
                ("credit", "3000", "100.00", None),
            ],
        );
        let long_terms = if debit_terms {
            // General maturity terms admit either side under v2. The debit
            // schedule is not another liability in the solvency population.
            format!(
                r#""obligation_maturity":[{{"ordinal":0,"status":"contractual","installments":[{{"due_date":"2026-05-15","amount":"1000.00 USD"}}]}},{{"ordinal":1,"status":"contractual","installments":[{{"due_date":"{long_due}","amount":"1000.00 USD"}}]}}]"#
            )
        } else {
            due(long_due, "1000.00")
        };
        let (code, out) = f.try_post(
            "long-debt",
            "2026-01-15",
            &[
                ("debit", "6000", "1000.00", None),
                ("credit", "2000", "1000.00", None),
            ],
            &long_terms,
        );
        assert_eq!(code, 0, "{}", out.render());
        let short = if short_terms {
            due("2026-05-15", "150.00")
        } else {
            String::new()
        };
        let (code, out) = f.try_post(
            "short-debt",
            "2026-04-01",
            &[
                ("debit", "7000", "150.00", None),
                ("credit", "2000", "150.00", None),
            ],
            &short,
        );
        assert_eq!(code, 0, "{}", out.render());
        f
    };
    let solvency = |f: &Fixture| {
        run(
            &f.book,
            &[
                "procedure",
                "run",
                "solvency.cash_flow_test",
                "--effective-through",
                "2026-04-30",
            ],
        )
    };
    let shortfall = |out: &Json| {
        let findings = rows(data(out), "findings");
        assert_eq!(findings.len(), 1, "{}", out.render());
        let statistic = findings[0].get("statistic").expect("statistic");
        assert_eq!(text(statistic, "name"), "cash_flow_shortfall");
        (
            integer(statistic, "value"),
            text(&findings[0], "narrative").to_string(),
        )
    };

    let scheduled = book_with("2026-12-31", true, false);
    let (code, dec31) = solvency(&scheduled);
    assert_eq!(code, 0, "{}", dec31.render());
    let paths = rows(data(&dec31), "liquidity_envelopes");
    assert_eq!(paths.len(), 1);
    let path = &paths[0];
    assert_eq!(text(path, "first_breach_date"), "2026-05-15");
    assert_eq!(text(path, "initial_cash_mantissa"), "10000");
    assert_eq!(text(path, "peak_deficit_mantissa"), "5000");
    assert_eq!(text(path, "min_headroom_mantissa"), "-5000");
    assert_eq!(text(path, "ordering"), "conservative_outflows_first");
    assert_eq!(text(path, "triggering_obligation_oid").len(), 64);
    assert_eq!(text(path, "triggering_entry").len(), 32);
    assert_eq!(integer(path, "triggering_ordinal"), 1);
    assert_eq!(text(path, "triggering_due_date"), "2026-05-15");
    assert_eq!(text(path, "triggering_amount_mantissa"), "15000");
    assert_eq!(text(path, "certificate_digest").len(), 64);
    assert_eq!(integer(path, "point_count"), 2);
    let funded = ok(
        &scheduled.book,
        &[
            "procedure",
            "run",
            "solvency.cash_flow_test",
            "--effective-through",
            "2026-04-30",
            "--param",
            "horizon_days=14",
        ],
    );
    assert!(rows(data(&funded), "findings").is_empty());
    let clear = &rows(data(&funded), "liquidity_envelopes")[0];
    assert_eq!(clear.get("first_breach_date"), Some(&Json::Null));
    assert_eq!(clear.get("triggering_obligation_oid"), Some(&Json::Null));
    assert_eq!(clear.get("triggering_entry"), Some(&Json::Null));
    assert_eq!(text(clear, "min_headroom_mantissa"), "10000");
    assert_eq!(text(clear, "peak_deficit_mantissa"), "0");
    assert_ne!(
        text(path, "certificate_digest"),
        text(clear, "certificate_digest")
    );
    for [verb, action] in [["procedure", "run"], ["finding", "record"]] {
        for (version, params) in [
            ("solvency.cash_flow_test@6", &["same_day_order=1"][..]),
            ("solvency.cash_flow_test@7", &["same_day_order=3"][..]),
            (
                "solvency.cash_flow_test@7",
                &["same_day_order=1", "same_day_order =2"][..],
            ),
        ] {
            let mut args = vec![verb, action, version, "--effective-through", "2026-04-30"];
            for param in params {
                args.extend(["--param", *param]);
            }
            let (code, refusal) = run(&scheduled.book, &args);
            assert_eq!(code, 2, "{refusal:?}");
            assert_eq!(text(&refusal, "event"), "error");
            assert!(refusal.render().contains("same_day_order"));
            if params.len() > 1 {
                assert!(refusal.render().contains("duplicate procedure parameter"));
            }
        }
    }
    check_signed_liquidity(&scheduled, paths);
    let (value, narrative) = shortfall(&dec31);
    assert_eq!(value, 5_000, "{narrative}");
    for part in [
        "liquid_cash=10000",
        "maturing_obligations=15000",
        "deferred_obligations=100000",
        "maturity_basis=authenticated_schedule",
    ] {
        assert!(narrative.contains(part), "{part}: {narrative}");
    }

    // Only the long debt's due date changes, and with it the verdict.
    let (code, may20) = solvency(&book_with("2026-05-20", true, false));
    assert_eq!(code, 0, "{}", may20.render());
    let (value, narrative) = shortfall(&may20);
    assert_eq!(value, 105_000, "{narrative}");
    let later = &rows(data(&may20), "liquidity_envelopes")[0];
    assert_eq!(text(later, "first_breach_date"), "2026-05-15");
    assert_eq!(text(later, "peak_deficit_mantissa"), "105000");
    assert_eq!(integer(later, "point_count"), 3);
    assert!(
        narrative.contains("maturing_obligations=115000")
            && narrative.contains("deferred_obligations=0"),
        "{narrative}"
    );

    // Planted: the 150.00 debt booked without terms is an open obligation
    // the schedule omits, so no maturity-based verdict is given.
    let (code, incomplete) = solvency(&book_with("2026-12-31", false, false));
    assert_eq!(code, 2, "{}", incomplete.render());
    assert_eq!(text(&incomplete, "event"), "error");
    let cause = data(&incomplete);
    assert_eq!(text(cause, "class"), "usage");
    assert!(cause.get("findings").is_none());
    let fix = text(cause, "fix");
    assert!(fix.contains("obligation_maturity"), "{fix}");
    assert!(fix.contains("open liability"), "{fix}");
    assert!(fix.contains("source documents"), "{fix}");
    assert!(
        incomplete
            .render()
            .contains("incomplete obligation schedule"),
        "{}",
        incomplete.render()
    );

    // The same payable history under v2 has the same shortfall even with
    // authenticated debit-side maturity. Counting that debit schedule as a
    // liability would overstate the 150.00 maturing obligations by 1000.00.
    let (code, mixed) = solvency(&book_with("2026-12-31", true, true));
    assert_eq!(code, 0, "{}", mixed.render());
    let (value, narrative) = shortfall(&mixed);
    assert_eq!(value, 5_000, "{narrative}");
    assert!(
        narrative.contains("maturing_obligations=15000")
            && narrative.contains("deferred_obligations=100000")
            && narrative.contains("maturity_basis=authenticated_schedule"),
        "{narrative}"
    );

    // Planted: the explicit receivable spelling remains debit-only, unlike
    // the general v2 schedule. These malformed terms never reach the journal.
    let f = Fixture::new();
    let before = ok(&f.book, &["book", "info"]);
    let (code, credit) = f.try_post(
        "credit-receivable-terms",
        "2026-01-15",
        &[
            ("debit", "6000", "40.00", None),
            ("credit", "2000", "40.00", None),
        ],
        r#""receivable_maturity":[{"ordinal":1,"status":"contractual","installments":[{"due_date":"2026-05-15","amount":"40.00 USD"}]}]"#,
    );
    assert_eq!(code, 2, "{}", credit.render());
    assert!(
        credit
            .render()
            .contains("receivable_maturity requires a debit leg"),
        "{}",
        credit.render()
    );
    assert_eq!(data(&ok(&f.book, &["book", "info"])), data(&before));
    let (code, short) = f.try_post(
        "short-terms",
        "2026-01-15",
        &[
            ("debit", "6000", "40.00", None),
            ("credit", "2000", "40.00", None),
        ],
        &due("2026-05-15", "30.00"),
    );
    assert_eq!(code, 2, "{}", short.render());
    assert!(
        short
            .render()
            .contains("installments must total exactly the leg's amount"),
        "{}",
        short.render()
    );
    assert_eq!(data(&ok(&f.book, &["book", "info"])), data(&before));
}

/// Real producer-to-verifier E2E round-trip for the min-plus cash-flow solvency
/// liquidity envelope (`fa-r8zg.3`): producer bytes from `fa_lantern::solvency`
/// verified offline by pure-`std` `fa_verify::solvency`, plus planted tamper controls.
#[test]
fn cash_flow_liquidity_envelope_producer_to_verify_roundtrip() {
    use std::collections::BTreeMap;

    use fa_lantern::solvency::{
        CovenantFloor, CreditLineFacility, SameDayOrder, ScheduledCashInflow, ScheduledCashOutflow,
        evaluate_liquidity_envelope,
    };
    use fa_model::Oid;
    use fa_time::DateDay;
    use fa_verify::solvency::{SolvencyEnvelopeExpectation, verify_cash_flow_liquidity_envelope};

    let d0 = DateDay::from_ymd(2026, 5, 1).unwrap();
    let d5 = DateDay::from_ymd(2026, 5, 6).unwrap();
    let d10 = DateDay::from_ymd(2026, 5, 11).unwrap();
    let d11 = DateDay::from_ymd(2026, 5, 12).unwrap();
    let d20 = DateDay::from_ymd(2026, 5, 21).unwrap();
    let d30 = DateDay::from_ymd(2026, 5, 31).unwrap();
    let ob_a = Oid([0x11; 32]);
    let inf_a = Oid([0x22; 32]);
    let line_id = Oid([0x33; 32]);
    let cov_id = Oid([0x44; 32]);

    // Producer computes an authentic min-plus liquidity envelope with a credit
    // line expiring on Day 10 and a covenant floor active across [d0, d30].
    let env = evaluate_liquidity_envelope(
        "solvency.cash_flow_test",
        d0,
        d30,
        SameDayOrder::ConservativeOutflowsFirst,
        500,
        &[ScheduledCashOutflow {
            obligation_oid: ob_a,
            due_date: d5,
            amount_mantissa: 600,
        }],
        &[ScheduledCashInflow {
            inflow_oid: inf_a,
            due_date: d20,
            amount_mantissa: 1_000,
        }],
        &[CreditLineFacility {
            facility_oid: line_id,
            ceiling_mantissa: 400,
            available_from: d0,
            expires_on: d10,
        }],
        &[CovenantFloor {
            covenant_oid: cov_id,
            min_cash_mantissa: 100,
            effective_from: d0,
            effective_through: d30,
        }],
    )
    .expect("producer min-plus envelope must evaluate");
    // Day 5: cash = -100, credit = +400, cov = 100 -> headroom = +200.
    // Day 11 (after expiry): cash = -100, credit = 0, cov = 100 -> headroom = -200 (breach!).
    assert_eq!(env.first_breach_date, Some(d11));
    assert_eq!(env.peak_deficit_mantissa, 200);
    assert_eq!(env.min_headroom_mantissa, -200);

    let bytes = env.canonical_bytes().unwrap();
    let expect = SolvencyEnvelopeExpectation {
        expected_certificate_digest: Some(env.certificate_digest),
        pinned_obligation_due_dates: BTreeMap::from([(ob_a.0, d5.0)]),
        pinned_credit_ceilings: BTreeMap::from([(line_id.0, 400)]),
    };
    let verified = verify_cash_flow_liquidity_envelope(&bytes, &expect)
        .expect("pure-std fa-verify must accept authentic producer liquidity envelope bytes");
    assert_eq!(verified.certificate_digest, env.certificate_digest);
    assert_eq!(verified.first_breach_date, Some(d11.0));
    assert_eq!(verified.peak_deficit_mantissa, 200);
    assert_eq!(verified.min_headroom_mantissa, -200);
    assert_eq!(verified.points.len(), env.points.len());

    // Planted negative control 1: shifted maturity date caught by pinned expectation.
    let mut shifted = expect.clone();
    shifted.pinned_obligation_due_dates.insert(ob_a.0, d10.0);
    assert_eq!(
        verify_cash_flow_liquidity_envelope(&bytes, &shifted)
            .expect_err("maturity date mismatch must fail")
            .predicate,
        "solvency_maturity_tamper"
    );

    // Planted negative control 2: omitted in-horizon pinned obligation caught.
    let mut omitted = expect.clone();
    omitted
        .pinned_obligation_due_dates
        .insert([0x99; 32], d10.0);
    assert_eq!(
        verify_cash_flow_liquidity_envelope(&bytes, &omitted)
            .expect_err("omitted in-horizon pinned obligation must fail")
            .predicate,
        "solvency_maturity_tamper"
    );

    // Planted negative control 3: inflated credit ceiling caught by pinned expectation.
    let mut inflated = expect.clone();
    inflated.pinned_credit_ceilings.insert(line_id.0, 900);
    assert_eq!(
        verify_cash_flow_liquidity_envelope(&bytes, &inflated)
            .expect_err("inflated credit ceiling must fail")
            .predicate,
        "solvency_credit_ceiling_tamper"
    );

    // Planted negative control 4: flip one byte in the certificate digest trailer.
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        verify_cash_flow_liquidity_envelope(&tampered, &SolvencyEnvelopeExpectation::default())
            .expect_err("tampered certificate digest must fail")
            .predicate,
        "solvency_certificate_digest"
    );

    // Standalone static `fa-verify solvency` binary round-trip: exit 0 on
    // authentic producer envelope, exit 8 on planted maturity/credit tampers,
    // exit 2 on malformed arguments before opening any file.
    let env_bin = std::env::temp_dir().join(format!(
        "fa-solvency-liquidity-envelope-{}.bin",
        std::process::id()
    ));
    std::fs::write(&env_bin, &bytes).expect("write liquidity_envelope.bin");
    let cert_hex = fa_verify::blake3::hex(&env.certificate_digest);
    let ob_hex = fa_verify::blake3::hex(&ob_a.0);
    let line_hex = fa_verify::blake3::hex(&line_id.0);

    let cli_ok = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "solvency",
            env_bin.to_str().unwrap(),
            "--expect",
            &cert_hex,
            "--pin-maturity",
            &format!("{ob_hex}:{}", d5.0),
            "--pin-credit",
            &format!("{line_hex}:400"),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify solvency");
    let cli_stdout = String::from_utf8(cli_ok.stdout).unwrap();
    let cli_stderr = String::from_utf8(cli_ok.stderr).unwrap();
    assert_eq!(
        cli_ok.status.code(),
        Some(0),
        "fa-verify solvency failed: stdout={cli_stdout} stderr={cli_stderr}"
    );
    assert!(
        cli_stdout.contains("\"verdict\":\"verified\"")
            && cli_stdout.contains("\"peak_deficit_mantissa\":\"200\"")
            && cli_stdout.contains("\"legal_insolvency\":\"not_judged\""),
        "{cli_stdout}"
    );

    // Binary negative control 1: shifted obligation maturity date -> exit 8.
    let cli_shifted = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "solvency",
            env_bin.to_str().unwrap(),
            "--pin-maturity",
            &format!("{ob_hex}:{}", d10.0),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify shifted maturity");
    assert_eq!(cli_shifted.status.code(), Some(8));
    let shifted_json = String::from_utf8(cli_shifted.stdout).unwrap();
    assert!(
        shifted_json.contains("\"predicate\":\"solvency_maturity_tamper\"")
            && shifted_json.contains(&format!("obligation_oid={ob_hex}"))
            && shifted_json.contains(&format!(
                "headroom_delta=-600 headroom_from_day={} headroom_through_day={}",
                d5.0,
                d10.0 - 1
            )),
        "{shifted_json}"
    );

    // Binary negative control 2: inflated credit ceiling -> exit 8.
    let cli_inflated = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "solvency",
            env_bin.to_str().unwrap(),
            "--pin-credit",
            &format!("{line_hex}:900"),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify inflated credit");
    assert_eq!(cli_inflated.status.code(), Some(8));
    let credit_json = String::from_utf8(cli_inflated.stdout).unwrap();
    assert!(
        credit_json.contains("\"predicate\":\"solvency_credit_ceiling_tamper\"")
            && credit_json.contains(&format!("facility_oid={line_hex}"))
            && credit_json.contains(&format!(
                "headroom_delta=-500 headroom_from_day={} headroom_through_day={}",
                d0.0, d10.0
            )),
        "{credit_json}"
    );

    // Recompute valid envelopes with changed inputs. Both still replay
    // internally and have the same peak deficit after the line expires.
    // Only the independent pins expose the local change in headroom.
    for (due, ceiling, predicate, impact) in [
        (
            DateDay::from_ymd(2026, 5, 7).unwrap(),
            400,
            "solvency_maturity_tamper",
            format!(
                "headroom_delta=600 headroom_from_day={} headroom_through_day={}",
                d5.0, d5.0
            ),
        ),
        (
            d5,
            399,
            "solvency_credit_ceiling_tamper",
            format!(
                "headroom_delta=-1 headroom_from_day={} headroom_through_day={}",
                d0.0, d10.0
            ),
        ),
    ] {
        let changed = evaluate_liquidity_envelope(
            "solvency.cash_flow_test",
            d0,
            d30,
            env.ordering,
            env.initial_cash,
            &[ScheduledCashOutflow {
                due_date: due,
                ..env.outflows[0].clone()
            }],
            &env.inflows,
            &[CreditLineFacility {
                ceiling_mantissa: ceiling,
                ..env.credit_lines[0].clone()
            }],
            &env.covenants,
        )
        .unwrap();
        assert_ne!(changed.certificate_digest, env.certificate_digest);
        let artifact = changed.canonical_bytes().unwrap();
        let replay =
            verify_cash_flow_liquidity_envelope(&artifact, &SolvencyEnvelopeExpectation::default())
                .unwrap();
        assert_eq!(replay.peak_deficit_mantissa, 200);
        std::fs::write(&env_bin, artifact).unwrap();
        let refused = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .args([
                "solvency",
                env_bin.to_str().unwrap(),
                "--pin-maturity",
                &format!("{ob_hex}:{}", d5.0),
                "--pin-credit",
                &format!("{line_hex}:400"),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(8));
        let report = String::from_utf8(refused.stdout).unwrap();
        assert!(
            report.contains(predicate) && report.contains(&impact),
            "{report}"
        );
    }

    // Binary usage control: malformed --pin-maturity refused before file I/O -> exit 2.
    let cli_usage = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "solvency",
            "/nonexistent/should_not_be_opened.bin",
            "--pin-maturity",
            "bad-pin",
            "--json",
        ])
        .output()
        .expect("spawn fa-verify solvency usage");
    assert_eq!(cli_usage.status.code(), Some(2));
    let _ = std::fs::remove_file(&env_bin);
}

#[test]
fn payroll_ghost_version_two_certificates_still_replay() {
    let f = Fixture::new();
    // Add a payroll expense account holding the `payroll` role plus two employees.
    let payroll = f.file(
        "payroll-account.json",
        r#"{"code":"6100","name":"Salaries and wages","type":"Expense","unit":"USD"}"#,
    );
    ok(
        &f.book,
        &["chart", "open", &payroll, "--opened", "2026-01-01"],
    );
    ok(&f.book, &["chart", "role", "6100", "payroll"]);
    for (code, acct) in [("EMP-01", "BANK-01"), ("EMP-02", "BANK-02")] {
        let party = f.file(
            &format!("{code}.json"),
            &format!(
                r#"{{"code":"{code}","kind":"Employee","name":"{code}","identifiers":{{"bank_account":"{acct}"}}}}"#
            ),
        );
        ok(&f.book, &["party", "add", &party]);
    }

    // Two distinct employees paid the same salary 3,125.40 USD on Friday 2026-02-13.
    f.post(
        "pay-emp-01",
        "2026-02-13",
        &[
            ("debit", "6100", "3125.40", Some("EMP-01")),
            ("credit", "1000", "3125.40", None),
        ],
    );
    f.post(
        "pay-emp-02",
        "2026-02-13",
        &[
            ("debit", "6100", "3125.40", Some("EMP-02")),
            ("credit", "1000", "3125.40", None),
        ],
    );

    // 1. Current v3 reports zero findings for two distinct employees on the same salary.
    let v3_out = ok(&f.book, &["procedure", "run", "payroll.ghost"]);
    assert_eq!(integer(data(&v3_out), "version"), 3);
    assert_eq!(integer(data(&v3_out), "finding_count"), 0);

    // 2. Superseded v2 can still be certified and replayed verbatim through `fa replay`.
    let cert_path = f.dir.join("payroll-ghost-v2.cert");
    let (code, events) = run_events(
        &f.book,
        &[
            "procedure",
            "run",
            "payroll.ghost@2",
            "--certificate-out",
            cert_path.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{events:?}");
    let v2_report = events
        .iter()
        .find(|e| e.get("event").and_then(Json::as_str) == Some("procedure_run"))
        .expect("v2 procedure event");
    assert_eq!(integer(data(v2_report), "version"), 2);
    assert_eq!(integer(data(v2_report), "finding_count"), 1);

    let replayed = ok(&f.book, &["replay", cert_path.to_str().unwrap()]);
    assert_eq!(replayed.get("data"), v2_report.get("data"));
    assert_eq!(replayed.get("coordinate"), v2_report.get("coordinate"));
    assert_eq!(integer(data(&replayed), "version"), 2);
    assert_eq!(integer(data(&replayed), "finding_count"), 1);
}

/// What `fa --book <book> <args>` prints for a person.
fn human(book: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{args:?}: {stdout}");
    stdout
}

fn invested() -> Fixture {
    let f = Fixture::new();
    f.post(
        "invested",
        "2026-01-10",
        &[
            ("debit", "1000", "100.00", None),
            ("credit", "3000", "100.00", Some("INV-A")),
        ],
    );
    f
}

/// fa-r8zg.42: a procedure whose records are absent says that nothing was
/// tested, which records are missing and how to add them, to a person and to
/// a program alike. A family run counts such procedures apart.
#[test]
fn an_untested_procedure_is_never_printed_as_clean() {
    let f = invested();
    let args = ["procedure", "run", "graph.related_party_exposure"];
    let out = ok(&f.book, &args);
    assert_eq!(integer(data(&out), "finding_count"), 0);
    let coverage = data(&out).get("coverage").expect("coverage");
    assert_eq!(text(coverage, "outcome"), "not_tested");
    let missing = rows(coverage, "missing");
    assert_eq!(missing.len(), 1, "{}", out.render());
    assert_eq!(text(&missing[0], "kind"), "relationships");
    assert_eq!(integer(&missing[0], "observed"), 0);
    assert!(text(&missing[0], "add_command").starts_with("fa party relate"));
    let examined: Vec<(&str, i128)> = rows(coverage, "examined")
        .iter()
        .map(|row| (text(row, "kind"), integer(row, "count")))
        .collect();
    assert_eq!(examined, [("postings", 1), ("relationships", 0)]);

    let shown = human(&f.book, &args);
    assert!(shown.contains("Nothing was tested: "), "{shown}");
    assert!(shown.contains("fa party relate"), "{shown}");
    assert!(!shown.contains("finding(s)"), "{shown}");

    // A script can insist: the report still comes first, then the refusal.
    let (code, events) = run_events(&f.book, &[&args[..], &["--require-tested"]].concat());
    assert_eq!(code, 3, "{events:?}");
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].get("data"), out.get("data"));
    assert_eq!(text(&events[1], "event"), "error");
    assert!(
        events[1].render().contains("fa party relate"),
        "{}",
        events[1].render()
    );
    let tested = ["procedure", "run", "jet.round_amounts", "--require-tested"];
    let coverage = ok(&f.book, &tested);
    let coverage = data(&coverage).get("coverage").expect("coverage");
    assert_eq!(text(coverage, "outcome"), "tested");

    let (code, events) = run_events(&f.book, &["jet", "--require-tested"]);
    assert_eq!(code, 3, "{events:?}");
    let (refusal, events) = events.split_last().expect("a refusal");
    assert_eq!(text(refusal, "event"), "error");
    let untested: Vec<&str> = events
        .iter()
        .filter(|event| text(event, "event") == "procedure_run")
        .map(data)
        .filter(|run| text(run.get("coverage").expect("coverage"), "outcome") == "not_tested")
        .map(|run| text(run, "procedure"))
        .collect();
    assert!(
        !untested.is_empty(),
        "one entry cannot feed every journal test"
    );
    let summary = data(events.last().expect("a family summary"));
    let counted: Vec<&str> = rows(summary, "not_tested")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(counted, untested);

    // A recorded run keeps saying so, wherever it is read again.
    let record = ["finding", "record", "graph.related_party_exposure"];
    let recorded = ok(&f.book, &record);
    assert_eq!(integer(data(&recorded), "finding_count"), 0);
    let coverage = data(&recorded).get("coverage").expect("coverage");
    assert_eq!(text(coverage, "outcome"), "not_tested");
    let certificate = format!("C:{}", text(data(&recorded), "certificate"));
    let list = ["finding", "list", "--certificate", &certificate];
    let listed = ok(&f.book, &list);
    assert_eq!(data(&listed).get("coverage"), Some(coverage));
    ok(&f.book, &["finding", "record", "jet.round_amounts"]);
    let runs = ok(&f.book, &["finding", "runs"]);
    let stated: Vec<(&str, &str)> = rows(data(&runs), "runs")
        .iter()
        .map(|run| (text(run, "procedure"), text(run, "coverage")))
        .collect();
    assert_eq!(
        stated,
        [
            ("graph.related_party_exposure", "not_tested"),
            ("jet.round_amounts", "tested"),
        ]
    );
    for args in [&record[..], &list] {
        let shown = human(&f.book, args);
        assert!(shown.contains(": nothing to test"), "{shown}");
        assert!(shown.contains("Nothing was tested: "), "{shown}");
        assert!(shown.contains("fa party relate"), "{shown}");
        assert!(!shown.contains("0 finding(s)"), "{shown}");
    }
    let shown = human(&f.book, &["finding", "runs"]);
    assert!(
        shown.contains("graph.related_party_exposure v2: nothing to test"),
        "{shown}"
    );
    // So does the working paper made from it.
    for (format, told) in [
        ("md", "This run had nothing to test."),
        ("jsonl", "\"event\":\"coverage\",\"outcome\":\"not_tested\""),
    ] {
        let exported = ok(
            &f.book,
            &[
                "finding",
                "export",
                "--certificate",
                &certificate,
                "--export-format",
                format,
            ],
        );
        let content = text(data(&exported), "content");
        assert!(content.contains(told), "{format}: {content}");
        assert!(!content.contains("No observations"), "{content}");
    }
}

/// fa-r8zg.42: `--power` plants test schemes in memory and says how many the
/// procedure finds. The seed fixes them, the run's own result and the journal
/// stay as they were, and nothing implies a measurement that was not made.
#[test]
fn seeded_power_is_replayable_and_leaves_the_journal_unchanged() {
    let f = invested();
    let args = ["procedure", "run", "jet.round_amounts"];
    let plain = ok(&f.book, &args);
    assert_eq!(data(&plain).get("power"), Some(&Json::Null));

    let seeded = [&args[..], &["--power", "4", "--power-seed", "7"]].concat();
    let out = ok(&f.book, &seeded);
    let power = data(&out).get("power").expect("power");
    assert_eq!(power.get("measured"), Some(&Json::Bool(true)));
    assert_eq!(text(power, "claim"), "statistical");
    assert_eq!(text(power, "seed"), "7");
    let sizes: Vec<(&str, i128, i128)> = rows(power, "sizes")
        .iter()
        .map(|row| {
            (
                text(row, "size"),
                integer(row, "found"),
                integer(row, "planted"),
            )
        })
        .collect();
    assert_eq!(sizes, [("5,000 or more", 2, 2), ("below 1,000", 0, 2)]);
    let schemes = rows(power, "schemes");
    assert_eq!(schemes.len(), 4, "{}", out.render());
    assert!(schemes.iter().all(|scheme| {
        text(scheme, "amount").ends_with(" USD") && rows(scheme, "entries").len() == 1
    }));

    // The planted entries never reach the run itself, or the book.
    for key in ["findings", "population", "inputs_digest", "findings_digest"] {
        assert_eq!(data(&out).get(key), data(&plain).get(key), "{key}");
    }
    assert_eq!(ok(&f.book, &seeded).get("data"), out.get("data"));
    let after = ok(&f.book, &args);
    assert_eq!(after.get("data"), plain.get("data"));
    assert_eq!(after.get("coordinate"), plain.get("coordinate"));
    let other = [&args[..], &["--power", "4", "--power-seed", "8"]].concat();
    let other = ok(&f.book, &other);
    let other = data(&other).get("power").expect("power");
    assert_ne!(other.get("schemes"), power.get("schemes"));

    let shown = human(&f.book, &seeded);
    assert!(
        shown.contains(
            "found 2 of 2 planted schemes of 5,000 USD or more, and 0 of 2 below 1,000 USD"
        ),
        "{shown}"
    );
    assert!(shown.contains("real schemes may differ"), "{shown}");

    // No kind of test scheme: says so, rather than "found 0".
    let out = ok(
        &f.book,
        &["procedure", "run", "graph.ponzi_motif", "--power", "4"],
    );
    let power = data(&out).get("power").expect("power");
    assert_eq!(power.get("measured"), Some(&Json::Bool(false)));
    assert!(!text(power, "reason").is_empty());
    assert!(rows(power, "sizes").is_empty());

    for refused in [
        &["--power", "4", "--certify"][..],
        &["--power", "0"],
        &["--power", "201"],
        &["--power-seed", "7"],
    ] {
        let (code, out) = run(&f.book, &[&args[..], refused].concat());
        assert_eq!(code, 2, "{refused:?}: {}", out.render());
    }
}

/// A run over fixed windows tested only those windows, and says which.
#[test]
fn the_default_ponzi_window_is_reported_as_partly_tested() {
    let f = invested();
    let args = ["procedure", "run", "graph.ponzi_motif"];
    let out = ok(&f.book, &args);
    let coverage = data(&out).get("coverage").expect("coverage");
    assert_eq!(text(coverage, "outcome"), "partly_tested");
    let limits = rows(coverage, "limits");
    assert!(
        limits
            .iter()
            .filter_map(Json::as_str)
            .any(|limit| limit.contains("90") && limit.contains("2026-01-10")),
        "{}",
        out.render()
    );
    assert!(rows(coverage, "missing").is_empty());
    assert!(human(&f.book, &args).contains("(partly tested)"));
}

const TESTED: u8 = 0;
const NOT_TESTED: u8 = 1;

/// The bytes a certificate's output ends with when no threshold card is cited,
/// written out by hand: how many records of each kind there were, the outcome,
/// and each kind of which one was needed and none was there.
fn stated_coverage(examined: &[(u8, u64)], outcome: u8, missing: &[u8]) -> Vec<u8> {
    let mut w = fa_model::Writer::new();
    w.u8(0);
    w.u32(u32::try_from(examined.len()).unwrap());
    for (kind, count) in examined {
        w.u8(*kind).u64(*count);
    }
    w.u8(outcome);
    w.u32(u32::try_from(missing.len()).unwrap());
    for kind in missing {
        w.u8(*kind).u64(1).u64(0);
    }
    w.u32(0);
    w.finish().unwrap()
}

/// `certificate` with another end of its output, in the output format
/// `version`, with its lengths and its digest repaired.
fn with_coverage(certificate: &[u8], stated: &[u8], version: u8, instead: &[u8]) -> Vec<u8> {
    let decoded = fa::procedure_certificate::ProcedureCertificate::decode(certificate).unwrap();
    let mut output = decoded
        .output()
        .strip_suffix(stated)
        .expect("the output ends with the coverage the run stated")
        .to_vec();
    let format = b"fa:procedure-output:v2";
    assert_eq!(&output[4..4 + format.len()], format);
    output[4 + format.len() - 1] = version;
    output.extend_from_slice(instead);
    // The output is the last field in front of the digest.
    let start = certificate.len() - 32 - decoded.output().len() - 4;
    let mut body = certificate[..start].to_vec();
    body.extend_from_slice(&u32::try_from(output.len()).unwrap().to_le_bytes());
    body.extend_from_slice(&output);
    let digest = fa_model::domain_digest(b"fa:procedure-certificate-digest:v1", &[&body]);
    body.extend_from_slice(&digest);
    body
}

/// fa-r8zg.42: a certificate says whether its procedure had anything to test.
/// One issued before that still replays to its own bytes, is shown as
/// "coverage not recorded", and a repaired hash does not turn a run that
/// tested nothing into one that did.
#[test]
fn certificates_issued_before_coverage_still_replay() {
    let f = invested();
    for (procedure, outcome, stated) in [
        (
            "jet.round_amounts",
            "tested",
            stated_coverage(&[(1, 1)], TESTED, &[]),
        ),
        (
            "graph.related_party_exposure",
            "not_tested",
            stated_coverage(&[(1, 1), (10, 0)], NOT_TESTED, &[10]),
        ),
    ] {
        let path = f.dir.join(format!("{procedure}.cert"));
        let path = path.to_str().unwrap();
        let (code, events) = run_events(
            &f.book,
            &["procedure", "run", procedure, "--certificate-out", path],
        );
        assert_eq!(code, 0, "{events:?}");
        let issued = events
            .iter()
            .find(|event| text(event, "event") == "procedure_run")
            .expect("the certified run");
        let coverage = data(issued).get("coverage").expect("coverage");
        assert_eq!(text(coverage, "outcome"), outcome);
        assert_eq!(
            ok(&f.book, &["replay", path]).get("data"),
            issued.get("data")
        );

        let bytes = std::fs::read(path).unwrap();
        let older = with_coverage(&bytes, &stated, b'1', &[]);
        let older_path = f.dir.join(format!("{procedure}.older.cert"));
        std::fs::write(&older_path, &older).unwrap();
        let older_path = older_path.to_str().unwrap();
        let replayed = ok(&f.book, &["replay", older_path]);
        assert_eq!(data(&replayed).get("coverage"), Some(&Json::Null));
        for field in ["findings", "population", "inputs_digest", "findings_digest"] {
            assert_eq!(
                data(&replayed).get(field),
                data(issued).get(field),
                "{field}"
            );
        }
        let status = ok(&f.book, &["certificate", "status", older_path]);
        assert_eq!(text(data(&status), "status"), "Current");
        let shown = human(&f.book, &["replay", older_path]);
        assert!(shown.contains("coverage not recorded"), "{shown}");
        assert!(!shown.contains("Nothing was tested"), "{shown}");

        if outcome == "not_tested" {
            let claim = stated_coverage(&[(1, 1), (10, 1)], TESTED, &[]);
            let forged = with_coverage(&bytes, &stated, b'2', &claim);
            let forged_path = f.dir.join(format!("{procedure}.forged.cert"));
            std::fs::write(&forged_path, &forged).unwrap();
            let (code, refused) = run(&f.book, &["replay", forged_path.to_str().unwrap()]);
            assert_eq!(code, 8, "{}", refused.render());
        }
    }
}
