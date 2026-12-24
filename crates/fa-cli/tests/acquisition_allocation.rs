//! End-to-end acceptance tests for evidence-bound acquisition-date
//! consolidation allocations (`fa-consolidation-acquisition-allocation-7jbc`,
//! plan §12.3, ASC 805 / IFRS 3 / Reg S-X Article 11).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

const RECIPIENT: &str = env!("CARGO_BIN_FILE_FA_VERIFY");

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-acq-alloc-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("temp dir: {err}"),
        }
    }
}

fn run_fa(book: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .args(["--json", "--via", "direct"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .expect("spawn fa");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    (output.status.code().unwrap_or(-1), stdout, stderr)
}

fn ok_events(book: &Path, args: &[&str]) -> Vec<Json> {
    let (code, stdout, stderr) = run_fa(book, args);
    assert_eq!(
        code, 0,
        "fa {args:?} failed (exit {code}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stderr.is_empty(), "unexpected stderr on exit 0: {stderr}");
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let registry = fa_cli::verbs::registry().expect("verbs.toml");
            let event = registry.check_line(line).expect("registered robot payload");
            match args {
                ["entity", "acquisition-allocation", ..] => {
                    assert_eq!(event, "acquisition_allocation_recorded");
                }
                ["entity", "acquisition-allocations", ..] => {
                    assert_eq!(event, "acquisition_allocations");
                }
                _ => {}
            }
            json::parse(line).expect("valid robot json")
        })
        .collect()
}

fn ok_last_data(book: &Path, args: &[&str]) -> Json {
    ok_events(book, args)
        .pop()
        .expect("at least one event")
        .get("data")
        .expect("data payload")
        .clone()
}

fn write_json(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write fixture");
    path.to_str().expect("utf8 path").to_string()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "even hex length");
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex byte"))
        .collect()
}

fn find_bs_line<'a>(event: &'a Json, code: &str) -> &'a str {
    let bs = event
        .get("data")
        .expect("data")
        .get("balance_sheet")
        .expect("balance_sheet");
    let lines = bs
        .get("lines")
        .and_then(Json::as_arr)
        .expect("balance_sheet.lines");
    for line in lines {
        if line.get("code").and_then(Json::as_str) == Some(code) {
            return line
                .get("amounts")
                .and_then(Json::as_arr)
                .and_then(|a| a.first())
                .and_then(Json::as_str)
                .expect("first amount");
        }
    }
    panic!("balance sheet line `{code}` not found in {bs:?}");
}

fn setup_group_book(dir: &Path) -> (PathBuf, String) {
    let book = dir.join("book");
    ok_events(
        &book,
        &[
            "book",
            "create",
            "--name",
            "AcqGroup",
            "--base-unit",
            "USD",
            "--entity",
            "PARENT:Parent Corp",
            "--entity",
            "SUB:Acquired Sub",
        ],
    );
    let chart = write_json(
        dir,
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1100","name":"Intercompany Receivable","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"1500","name":"PP&E","type":"Asset","unit":"USD"},
{"code":"1600","name":"Investment in Subsidiary","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"1800","name":"Goodwill","type":"Asset","unit":"USD"},
{"code":"2100","name":"Intercompany Payable","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"2500","name":"Deferred Tax Liability","type":"Liability","unit":"USD"},
{"code":"3000","name":"Contributed Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Retained Earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"Noncontrolling Interest","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5900","name":"NCI Income Allocation","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}
]}"#,
    );
    ok_events(&book, &["chart", "import", &chart]);
    ok_events(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok_events(&book, &["period", "open", "FY2026-P01"]);
    ok_events(&book, &["period", "open", "FY2026-P02"]);
    ok_events(
        &book,
        &[
            "party",
            "relate",
            "PARENT",
            "SUB",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-01-01",
            "--pct",
            "1/1",
        ],
    );
    let support = write_json(dir, "support.txt", "Acquisition-date support workpaper");
    let doc = ok_last_data(
        &book,
        &[
            "document",
            "add",
            &support,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ],
    );
    let doc_oid = format!("D:{}", text(&doc, "oid"));
    (book, doc_oid)
}

fn post_entry(book: &Path, dir: &Path, name: &str, body: &str) {
    let path = write_json(dir, name, body);
    ok_events(book, &["post", "--intent", &path]);
}

#[test]
fn no_goodwill_purchase_price_mismatch_reconciles() {
    let dir = temp_dir("no-gw");
    let (book, doc_oid) = setup_group_book(&dir);

    // ConocoPhillips-style purchase-price mismatch with zero goodwill:
    // Parent invests 16,558.00 USD (20,000 capital -> 3,442 cash + 16,558 investment).
    // Subsidiary carries 10,558.00 USD PP&E, 8,088.00 USD contributed capital,
    // and 2,470.00 USD pre-acquisition retained earnings.
    post_entry(
        &book,
        &dir,
        "parent-open.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "parent-open",
  "description": "Parent funding and acquisition",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1000", "amount": "3442.00 USD", "entity": "PARENT"}},
    {{"side": "debit", "account": "1600", "amount": "16558.00 USD", "entity": "PARENT"}},
    {{"side": "credit", "account": "3000", "amount": "20000.00 USD", "entity": "PARENT"}}
  ]
}}"#
        ),
    );
    post_entry(
        &book,
        &dir,
        "sub-open.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "sub-open",
  "description": "Subsidiary pre-acquisition balances",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1500", "amount": "10558.00 USD", "entity": "SUB"}},
    {{"side": "credit", "account": "3000", "amount": "8088.00 USD", "entity": "SUB"}},
    {{"side": "credit", "account": "3100", "amount": "2470.00 USD", "entity": "SUB"}}
  ]
}}"#
        ),
    );

    // Without an acquisition allocation, consolidation must refuse with FA-REF-194.
    let (code, stdout, _) = run_fa(&book, &["consolidate", "--period", "FY2026-P01"]);
    assert_eq!(code, 3, "expected refusal without allocation:\n{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");

    // Record the reviewed, evidence-bound acquisition allocation (0 goodwill):
    // Excess = 16558 - 8088 = 8470 == 8000 (PP&E) + 2470 (pre-acq RE) - 2000 (DTL) + 0 (GW).
    let alloc_file = write_json(
        &dir,
        "ppa-no-gw.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "16558.00 USD",
  "historical_equity": "8088.00 USD",
  "goodwill": "0.00 USD",
  "components": [
    {{"entity": "SUB", "account": "1500", "side": "debit", "amount": "8000.00 USD", "label": "PP&E fair-value step-up"}},
    {{"entity": "SUB", "account": "3100", "side": "debit", "amount": "2470.00 USD", "label": "Pre-acquisition retained earnings"}},
    {{"entity": "SUB", "account": "2500", "side": "credit", "amount": "2000.00 USD", "label": "Deferred tax liability"}}
  ],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    let recorded = ok_last_data(&book, &["entity", "acquisition-allocation", &alloc_file]);
    assert_eq!(recorded.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(text(&recorded, "goodwill"), "0.00 USD");
    assert_eq!(recorded.get("components"), Some(&Json::Int(3)));

    // Exact retry is idempotent.
    let retry = ok_last_data(&book, &["entity", "acquisition-allocation", &alloc_file]);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));

    // Listing reflects the committed allocation.
    let listed = ok_last_data(&book, &["entity", "acquisition-allocations"]);
    let allocs = listed
        .get("allocations")
        .and_then(Json::as_arr)
        .expect("allocations");
    assert_eq!(allocs.len(), 1);
    assert_eq!(text(&allocs[0], "consideration"), "16558.00 USD");

    // Certify and verify both native and functional bases.
    for functional in [false, true] {
        let cert_path = dir.join(if functional {
            "no-gw-func.cert"
        } else {
            "no-gw-native.cert"
        });
        let mut args = vec![
            "consolidate",
            "--period",
            "FY2026-P01",
            "--certify",
            "--certificate-out",
            cert_path.to_str().unwrap(),
        ];
        if functional {
            args.push("--functional");
        }
        let events = ok_events(&book, &args);
        assert_eq!(find_bs_line(&events[0], "assets"), "22000.00 USD");
        assert_eq!(find_bs_line(&events[0], "liabilities"), "2000.00 USD");
        assert_eq!(find_bs_line(&events[0], "total_equity"), "20000.00 USD");
        let retained = format!("C:{}", text(events[1].get("data").unwrap(), "oid"));
        let replayed = ok_events(&book, &["replay", &retained]);
        assert_eq!(replayed[0], events[0]);

        // Produce and independently verify offline bundle.
        let cp = ok_last_data(&book, &["checkpoint", "create", "--grant", "witness"]);
        let signed = ok_last_data(
            &book,
            &["proof", "signed-checkpoint", "--state", text(&cp, "oid")],
        );
        let key: [u8; 32] = unhex(text(&signed, "checkpoint_public_key"))
            .try_into()
            .expect("32-byte key");
        let bundle_path = cert_path.with_extension("fab");
        let receipt_path = cert_path.with_extension("receipt");
        ok_events(
            &book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &retained,
                "--out",
                bundle_path.to_str().unwrap(),
                "--receipt-out",
                receipt_path.to_str().unwrap(),
            ],
        );
        let cert = fa::ReportCertificate::decode(&std::fs::read(&cert_path).unwrap()).unwrap();
        let verified = fa_verify::report::verify_report_expected(
            &std::fs::read(&bundle_path).unwrap(),
            &[key],
            None,
            Some(&std::fs::read(&receipt_path).unwrap()),
            Some(&cert.digest),
        )
        .expect("offline fa-verify report recomputation must pass");
        assert_eq!(verified.output, cert.output);
        let c = verified.consolidation.expect("consolidation report");
        assert_eq!(
            c.equity_reconciliations[0].consolidated_total_equity,
            2_000_000
        );
    }

    // Equal-capital control book (no allocation needed) keeps existing behavior unchanged.
    let eq_dir = temp_dir("equal-cap-control");
    let (eq_book, eq_doc) = setup_group_book(&eq_dir);
    post_entry(
        &eq_book,
        &eq_dir,
        "eq-parent.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "eq-parent",
  "description": "Equal capital investment",
  "evidence": ["{eq_doc}"],
  "legs": [
    {{"side": "debit", "account": "1600", "amount": "1000.00 USD", "entity": "PARENT"}},
    {{"side": "credit", "account": "3000", "amount": "1000.00 USD", "entity": "PARENT"}}
  ]
}}"#
        ),
    );
    post_entry(
        &eq_book,
        &eq_dir,
        "eq-sub.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "eq-sub",
  "description": "Equal capital subsidiary",
  "evidence": ["{eq_doc}"],
  "legs": [
    {{"side": "debit", "account": "1000", "amount": "1000.00 USD", "entity": "SUB"}},
    {{"side": "credit", "account": "3000", "amount": "1000.00 USD", "entity": "SUB"}}
  ]
}}"#
        ),
    );
    let eq_events = ok_events(&eq_book, &["consolidate", "--period", "FY2026-P01"]);
    assert_eq!(find_bs_line(&eq_events[0], "assets"), "1000.00 USD");
    assert_eq!(find_bs_line(&eq_events[0], "total_equity"), "1000.00 USD");
}

#[test]
fn certified_goodwill_replays_and_verifies() {
    let dir = temp_dir("goodwill");
    let (book, doc_oid) = setup_group_book(&dir);

    // Occidental-style acquisition with goodwill:
    // Parent invests 16,885.00 USD (30,000 capital -> 13,115 cash + 16,885 investment).
    // Subsidiary carries 10,000.00 USD PP&E and 10,000.00 USD contributed capital.
    // Excess = 6,885.00 USD = 1,000.00 PP&E step-up + 5,885.00 Goodwill.
    post_entry(
        &book,
        &dir,
        "parent-gw.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "parent-gw",
  "description": "Parent acquisition with goodwill",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1000", "amount": "13115.00 USD", "entity": "PARENT"}},
    {{"side": "debit", "account": "1600", "amount": "16885.00 USD", "entity": "PARENT"}},
    {{"side": "credit", "account": "3000", "amount": "30000.00 USD", "entity": "PARENT"}}
  ]
}}"#
        ),
    );
    post_entry(
        &book,
        &dir,
        "sub-gw.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "sub-gw",
  "description": "Subsidiary historical balances",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1500", "amount": "10000.00 USD", "entity": "SUB"}},
    {{"side": "credit", "account": "3000", "amount": "10000.00 USD", "entity": "SUB"}}
  ]
}}"#
        ),
    );

    let ppa = write_json(
        &dir,
        "ppa-gw.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "16885.00 USD",
  "historical_equity": "10000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "5885.00 USD",
  "components": [
    {{"entity": "SUB", "account": "1500", "side": "debit", "amount": "1000.00 USD", "label": "Identifiable PP&E step-up"}}
  ],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    ok_events(&book, &["entity", "acquisition-allocation", &ppa]);

    let cert_path = dir.join("gw-p01.cert");
    let certified = ok_events(
        &book,
        &[
            "consolidate",
            "--period",
            "FY2026-P01",
            "--certify",
            "--certificate-out",
            cert_path.to_str().unwrap(),
        ],
    );
    assert_eq!(find_bs_line(&certified[0], "assets"), "30000.00 USD");
    assert_eq!(find_bs_line(&certified[0], "total_equity"), "30000.00 USD");
    let retained = format!("C:{}", text(certified[1].get("data").unwrap(), "oid"));
    let replayed = ok_events(&book, &["replay", &retained]);
    assert_eq!(replayed[0], certified[0]);

    // Produce a verifiable bundle and verify via BOTH fa_verify library AND standalone fa-verify binary!
    let cp = ok_last_data(&book, &["checkpoint", "create", "--grant", "witness"]);
    let signed = ok_last_data(
        &book,
        &["proof", "signed-checkpoint", "--state", text(&cp, "oid")],
    );
    let key_hex = text(&signed, "checkpoint_public_key").to_string();
    let key: [u8; 32] = unhex(&key_hex).try_into().expect("32-byte key");
    let bundle_path = dir.join("gw-p01.fab");
    let receipt_path = dir.join("gw-p01.receipt");
    ok_events(
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &retained,
            "--out",
            bundle_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ],
    );
    let cert = fa::ReportCertificate::decode(&std::fs::read(&cert_path).unwrap()).unwrap();
    let verified = fa_verify::report::verify_report_expected(
        &std::fs::read(&bundle_path).unwrap(),
        &[key],
        None,
        Some(&std::fs::read(&receipt_path).unwrap()),
        Some(&cert.digest),
    )
    .expect("offline goodwill verification must pass");
    assert_eq!(verified.output, cert.output);

    let bin_out = Command::new(RECIPIENT)
        .args([
            "report",
            bundle_path.to_str().unwrap(),
            "--key",
            &key_hex,
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify");
    assert_eq!(
        bin_out.status.code(),
        Some(0),
        "standalone fa-verify report failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bin_out.stdout),
        String::from_utf8_lossy(&bin_out.stderr)
    );

    // P01 certificate is Current.
    let status_before = ok_last_data(&book, &["certificate", "status", &retained]);
    assert_eq!(text(&status_before, "status"), "Current");

    // Period transition: a measurement-period adjustment dated 2026-02-01 affects
    // P02 (shifting 500 from Goodwill to PP&E) without superseding P01!
    let ppa_p02 = write_json(
        &dir,
        "ppa-gw-p02.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-02-01",
  "ownership_bps": 10000,
  "consideration": "16885.00 USD",
  "historical_equity": "10000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "5385.00 USD",
  "components": [
    {{"entity": "SUB", "account": "1500", "side": "debit", "amount": "1500.00 USD", "label": "Measurement-period PP&E update"}}
  ],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    ok_events(&book, &["entity", "acquisition-allocation", &ppa_p02]);
    let status_after_p02 = ok_last_data(&book, &["certificate", "status", &retained]);
    assert_eq!(text(&status_after_p02, "status"), "Current");

    let p02 = ok_events(
        &book,
        &["consolidate", "--period", "FY2026-P02", "--certify"],
    );
    assert_eq!(find_bs_line(&p02[0], "assets"), "30000.00 USD");
    assert_eq!(find_bs_line(&p02[0], "total_equity"), "30000.00 USD");

    // A restated P01 allocation (acquisition_date 2026-01-15 <= 2026-01-31) supersedes P01!
    let ppa_p01_restate = write_json(
        &dir,
        "ppa-gw-p01-restate.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-15",
  "ownership_bps": 10000,
  "consideration": "16885.00 USD",
  "historical_equity": "10000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "5685.00 USD",
  "components": [
    {{"entity": "SUB", "account": "1500", "side": "debit", "amount": "1200.00 USD", "label": "Restated P01 PP&E step-up"}}
  ],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    ok_events(
        &book,
        &["entity", "acquisition-allocation", &ppa_p01_restate],
    );
    let status_superseded = ok_last_data(&book, &["certificate", "status", &retained]);
    assert_eq!(text(&status_superseded, "status"), "SupersededBy");
    // Original certificate still replays identically as originally reported.
    assert_eq!(ok_events(&book, &["replay", &retained])[0], certified[0]);
}

#[test]
fn unbound_allocation_refuses_before_certificate() {
    let dir = temp_dir("negative-controls");
    let (book, doc_oid) = setup_group_book(&dir);

    post_entry(
        &book,
        &dir,
        "parent-neg.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "parent-neg",
  "description": "Parent investment above capital",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1600", "amount": "1500.00 USD", "entity": "PARENT"}},
    {{"side": "credit", "account": "3000", "amount": "1500.00 USD", "entity": "PARENT"}}
  ]
}}"#
        ),
    );
    post_entry(
        &book,
        &dir,
        "sub-neg.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-01",
  "idempotency_key": "sub-neg",
  "description": "Sub capital",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1000", "amount": "1000.00 USD", "entity": "SUB"}},
    {{"side": "credit", "account": "3000", "amount": "1000.00 USD", "entity": "SUB"}}
  ]
}}"#
        ),
    );

    // 1. Unbound mismatch refuses before issuing any certificate.
    let (code, stdout, _) = run_fa(
        &book,
        &["consolidate", "--period", "FY2026-P01", "--certify"],
    );
    assert_eq!(code, 3, "{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");

    // 2. Missing evidence OID is refused.
    let missing_ev = write_json(
        &dir,
        "missing-ev.json",
        r#"{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "500.00 USD",
  "components": [],
  "evidence": "D:1111111111111111111111111111111111111111111111111111111111111111"
}"#,
    );
    let (code, stdout, _) = run_fa(&book, &["entity", "acquisition-allocation", &missing_ev]);
    assert_eq!(code, 3, "{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");

    // 3. Unreviewed self-sourced (AgentUpload) document is refused before review!
    let agent_file = write_json(&dir, "agent-ppa.txt", "Agent-drafted PPA schedule");
    let agent_doc = ok_last_data(
        &book,
        &[
            "document",
            "add",
            &agent_file,
            "--kind",
            "Workpaper",
            "--grade",
            "AgentUpload",
            "--as",
            "agent-bot",
        ],
    );
    let agent_oid = format!("D:{}", text(&agent_doc, "oid"));
    let agent_ppa = write_json(
        &dir,
        "agent-ppa.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "500.00 USD",
  "components": [],
  "evidence": "{agent_oid}"
}}"#
        ),
    );
    let (code, stdout, _) = run_fa(&book, &["entity", "acquisition-allocation", &agent_ppa]);
    assert_eq!(code, 3, "unreviewed AgentUpload must be refused:\n{stdout}");
    assert!(stdout.contains("FA-REF-086"), "{stdout}");

    // 4. Unbalanced 1-cent allocation is refused.
    let unbalanced = write_json(
        &dir,
        "unbalanced.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "499.99 USD",
  "components": [],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    let (code, stdout, _) = run_fa(&book, &["entity", "acquisition-allocation", &unbalanced]);
    assert_eq!(code, 3, "{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");

    // 5. Non-Asset goodwill account (Liability 2500) is refused.
    let bad_gw_acct = write_json(
        &dir,
        "bad-gw-acct.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "2500",
  "goodwill": "500.00 USD",
  "components": [],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    let (code, stdout, _) = run_fa(&book, &["entity", "acquisition-allocation", &bad_gw_acct]);
    assert_eq!(code, 3, "{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");

    // An account the book does not have is the same refusal as everywhere else.
    for (name, goodwill_account, component_account) in [
        ("missing-goodwill", "9999", "1000"),
        ("missing-component", "1500", "9999"),
    ] {
        let intent = write_json(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "{goodwill_account}",
  "goodwill": "400.00 USD",
  "components": [{{"entity":"SUB","account":"{component_account}","side":"debit","amount":"100.00 USD","label":"step-up"}}],
  "evidence": "{doc_oid}"
}}"#
            ),
        );
        let (code, stdout, _) = run_fa(&book, &["entity", "acquisition-allocation", &intent]);
        assert_eq!(code, 3, "{name}: {stdout}");
        assert!(stdout.contains("FA-REF-004"), "{name}: {stdout}");
        assert!(stdout.contains("account `9999`"), "{name}: {stdout}");
    }

    // 6. Agent capability token cannot write an acquisition allocation directly to trunk,
    //    and a period-scoped read token is refused before observation on acquisition-allocations (Doctrine #8).
    let valid_ppa = write_json(
        &dir,
        "valid-ppa.json",
        &format!(
            r#"{{
  "parent": "PARENT",
  "subsidiary": "SUB",
  "acquisition_date": "2026-01-01",
  "ownership_bps": 10000,
  "consideration": "1500.00 USD",
  "historical_equity": "1000.00 USD",
  "goodwill_account": "1800",
  "goodwill": "500.00 USD",
  "components": [],
  "evidence": "{doc_oid}"
}}"#
        ),
    );
    let agent_tok = dir.join("agent.token").display().to_string();
    ok_events(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "agent-bot",
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--out",
            &agent_tok,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    let (code, stdout, _) = run_fa(
        &book,
        &[
            "entity",
            "acquisition-allocation",
            &valid_ppa,
            "--token",
            &agent_tok,
        ],
    );
    assert_eq!(
        code, 7,
        "agent direct write must safety-block (exit 7):\n{stdout}"
    );
    assert!(stdout.contains("FA-REF-011"), "{stdout}");
    assert!(
        stdout.contains("\"book\":null"),
        "must refuse before book observation:\n{stdout}"
    );

    let scoped_tok = dir.join("scoped.token").display().to_string();
    ok_events(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "scoped-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--period",
            "FY2026-P01",
            "--out",
            &scoped_tok,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
        ],
    );
    let (code, stdout, _) = run_fa(
        &book,
        &["entity", "acquisition-allocations", "--token", &scoped_tok],
    );
    assert_eq!(
        code, 7,
        "period-scoped token must safety-block whole-book acquisition-allocations (exit 7):\n{stdout}"
    );
    assert!(
        stdout.contains("\"book\":null"),
        "must refuse before book observation:\n{stdout}"
    );

    // Now have a distinct reviewer attest the AgentUpload document and verify admission succeeds!
    ok_events(
        &book,
        &[
            "attest",
            "review",
            &agent_oid,
            "--as",
            "reviewer-cpa",
            "--grant",
            "approve",
        ],
    );
    ok_events(&book, &["entity", "acquisition-allocation", &agent_ppa]);

    // 7. Produce certified bundle, tamper a single byte, and confirm standalone fa-verify exits 8!
    let cert_events = ok_events(
        &book,
        &["consolidate", "--period", "FY2026-P01", "--certify"],
    );
    let retained = format!("C:{}", text(cert_events[1].get("data").unwrap(), "oid"));
    let cp = ok_last_data(&book, &["checkpoint", "create", "--grant", "witness"]);
    let signed = ok_last_data(
        &book,
        &["proof", "signed-checkpoint", "--state", text(&cp, "oid")],
    );
    let key_hex = text(&signed, "checkpoint_public_key").to_string();
    let bundle_path = dir.join("neg.fab");
    let receipt_path = dir.join("neg.receipt");
    ok_events(
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &retained,
            "--out",
            bundle_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ],
    );
    let mut tampered = std::fs::read(&bundle_path).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let tampered_path = dir.join("neg-tampered.fab");
    std::fs::write(&tampered_path, &tampered).unwrap();
    let bin_bad = Command::new(RECIPIENT)
        .args([
            "report",
            tampered_path.to_str().unwrap(),
            "--key",
            &key_hex,
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify");
    assert_eq!(
        bin_bad.status.code(),
        Some(8),
        "tampered bundle must exit 8: stdout={} stderr={}",
        String::from_utf8_lossy(&bin_bad.stdout),
        String::from_utf8_lossy(&bin_bad.stderr)
    );

    // 8. Unmatched intercompany balances STILL refuse even with a valid acquisition allocation!
    post_entry(
        &book,
        &dir,
        "unmatched-ic.json",
        &format!(
            r#"{{
  "effective_date": "2026-01-10",
  "idempotency_key": "unmatched-ic",
  "description": "One-sided intercompany receivable",
  "evidence": ["{doc_oid}"],
  "legs": [
    {{"side": "debit", "account": "1100", "amount": "75.00 USD", "entity": "PARENT"}},
    {{"side": "credit", "account": "4000", "amount": "75.00 USD", "entity": "PARENT"}}
  ]
}}"#
        ),
    );
    let (code, stdout, _) = run_fa(
        &book,
        &["consolidate", "--period", "FY2026-P01", "--certify"],
    );
    assert_eq!(code, 3, "unmatched IC must still refuse:\n{stdout}");
    assert!(stdout.contains("FA-REF-194"), "{stdout}");
}
