//! CLI integration tests for GL/aging/cash-flow reports, docket/steward,
//! allocation/settlement, recorded-time invariants, teller truthfulness,
//! verify periods, TOON output, capability revocation, lots, REA entities,
//! operational intents, and counterfactual scenarios (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

/// fa-w5m6: GL detail, roll-forward, aging (+ reconciliation), direct/indirect
/// cash-flow, summary trial balance, statement diff/trace, and open-items --as-of
/// are wired end-to-end on the CLI and conform to the robot schema.
#[test]
fn gl_detail_roll_forward_aging_cash_flow_summary_tb_and_statement_diff_trace_end_to_end()
-> std::io::Result<()> {
    let dir = tmp("fa-w5m6-reports")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "args={args:?}\nstderr={err}");
        out
    };

    ok(&["book", "create", "--name", "Reports & GL Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"10","name":"Assets","type":"Asset","leaf":false,"unit":"USD"},
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD","parent":"10"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","leaf":true,"unit":"USD","parent":"10"},
            {"code":"1500","name":"Equipment","type":"Asset","leaf":true,"unit":"USD","parent":"10"},
            {"code":"4000","name":"Sales Revenue","type":"Revenue","leaf":true,"unit":"USD"},
            {"code":"6000","name":"Depreciation Expense","type":"Expense","leaf":true,"unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);

    // Entry 1: Cash sale on 2026-03-05 (1000.00 USD)
    let e1 = write(
        &dir,
        "e1.json",
        r#"{"effective_date":"2026-03-05","description":"cash sale","idempotency_key":"w5m6-1","legs":[{"side":"debit","account":"1000","amount":"1000.00 USD"},{"side":"credit","account":"4000","amount":"1000.00 USD"}]}"#,
    );
    let posted_e1 = doc(&ok(&["post", "--intent", &e1, "--evidence", &ev, "--json"]));
    let e1_digest = text(&posted_e1, "entry_digest").to_string();

    // Entry 2: Credit invoice on 2026-03-10 (400.00 USD)
    let e2 = write(
        &dir,
        "e2.json",
        r#"{"effective_date":"2026-03-10","description":"credit invoice","idempotency_key":"w5m6-2","legs":[{"side":"debit","account":"1200","amount":"400.00 USD"},{"side":"credit","account":"4000","amount":"400.00 USD"}]}"#,
    );
    let posted_e2 = doc(&ok(&["post", "--intent", &e2, "--evidence", &ev, "--json"]));
    let e2_digest = text(&posted_e2, "entry_digest").to_string();
    let seq_before = int(&posted_e2, "recorded_at").unwrap().to_string();

    // Entry 3: Non-cash depreciation on 2026-03-20 (150.00 USD)
    let e3 = write(
        &dir,
        "e3.json",
        r#"{"effective_date":"2026-03-20","description":"depreciation","idempotency_key":"w5m6-3","legs":[{"side":"debit","account":"6000","amount":"150.00 USD"},{"side":"credit","account":"1500","amount":"150.00 USD"}]}"#,
    );
    let posted_e3 = doc(&ok(&["post", "--intent", &e3, "--evidence", &ev, "--json"]));
    let e3_digest = text(&posted_e3, "entry_digest").to_string();
    let seq_after = int(&posted_e3, "recorded_at").unwrap().to_string();

    // 1. Summary Trial Balance (`fa tb --summary` and `fa tb --summary --root 10`)
    let full_stb_out = ok(&["tb", "--period", "FY2026-P03", "--summary", "--json"]);
    assert_eq!(field(&full_stb_out, "event"), Some("summary_trial_balance"));
    let full_stb = doc(&full_stb_out);
    assert_eq!(
        full_stb.get("complete"),
        Some(&Json::Bool(true)),
        "{full_stb_out}"
    );
    assert_eq!(
        full_stb.get("balanced"),
        Some(&Json::Bool(true)),
        "{full_stb_out}"
    );

    let stb_out = ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--summary",
        "--root",
        "10",
        "--json",
    ]);
    assert_eq!(field(&stb_out, "event"), Some("summary_trial_balance"));
    let stb = doc(&stb_out);
    assert_eq!(stb.get("complete"), Some(&Json::Bool(false)), "{stb_out}");
    let groups = arr(&stb, "groups");
    assert_eq!(groups.len(), 1, "{stb_out}");
    assert_eq!(text(&groups[0], "code"), "10");
    let group_rows = arr(&groups[0], "rows");
    assert_eq!(group_rows.len(), 1, "{stb_out}");
    assert_eq!(text(&group_rows[0], "net"), "1250.00 USD");
    let stb_human = ok(&["tb", "--period", "FY2026-P03", "--summary", "--root", "10"]);
    assert!(stb_human.contains("summary trial balance"), "{stb_human}");

    // 2. Statement Diff & Trace (`fa statement diff`, `fa statement trace`)
    let diff_out = ok(&[
        "statement",
        "diff",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        &seq_before,
        "--after",
        &seq_after,
        "--json",
    ]);
    assert_eq!(field(&diff_out, "event"), Some("statement_diff"));
    let sdiff = doc(&diff_out);
    assert_eq!(sdiff.get("amounts_changed"), Some(&Json::Bool(true)));
    assert_eq!(sdiff.get("unchanged"), Some(&Json::Bool(false)));
    assert!(!arr(&sdiff, "lines").is_empty(), "{diff_out}");
    let diff_human = ok(&[
        "statement",
        "diff",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        &seq_before,
        "--after",
        &seq_after,
    ]);
    assert!(diff_human.contains("balance-sheet diff"), "{diff_human}");

    let trace_out = ok(&[
        "statement",
        "trace",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        &seq_before,
        "--after",
        &seq_after,
        "--json",
    ]);
    assert_eq!(text(&robot_line(&trace_out), "event"), "statement_trace");
    let strace = doc(&trace_out);
    assert_eq!(strace.get("had_changes"), Some(&Json::Bool(true)));
    assert!(!arr(&strace, "publications").is_empty(), "{trace_out}");
    let trace_human = ok(&[
        "statement",
        "trace",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        &seq_before,
        "--after",
        &seq_after,
    ]);
    assert!(trace_human.contains("balance-sheet"), "{trace_human}");

    // 3. Open-Items `--as-of`
    let oi_early_raw = ok(&[
        "open-items",
        "--account",
        "1200",
        "--as-of",
        "2026-03-08",
        "--json",
    ]);
    let oi_early = doc(&oi_early_raw);
    assert_eq!(int(&oi_early, "count"), Some(0));
    assert!(oi_early_raw.contains(r#""effective":"as-of:2026-03-08""#));
    let oi_late_raw = ok(&[
        "open-items",
        "--account",
        "1200",
        "--as-of",
        "2026-03-15",
        "--json",
    ]);
    let oi_late = doc(&oi_late_raw);
    assert_eq!(int(&oi_late, "count"), Some(1));
    assert!(oi_late_raw.contains(r#""effective":"as-of:2026-03-15""#));

    // 4. GL Detail (`fa gl detail` and alias `fa gl-detail`)
    let gld_out = ok(&[
        "gl",
        "detail",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ]);
    assert_eq!(field(&gld_out, "event"), Some("general_ledger"));
    let gld = doc(&gld_out);
    let gld_cells = arr(&gld, "cells");
    assert_eq!(gld_cells.len(), 1);
    assert_eq!(text(&gld_cells[0], "account"), "1000");
    assert_eq!(text(&gld_cells[0], "closing"), "1000.00 USD");
    assert_eq!(int(&gld_cells[0], "line_count"), Some(1));
    let gld_alias = ok(&[
        "gl-detail",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ]);
    assert_eq!(gld_alias, gld_out);
    let gld_human = ok(&[
        "gl",
        "detail",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    assert!(gld_human.contains("gl detail"), "{gld_human}");

    // 5. Roll-Forward (`fa gl roll-forward` and alias `fa roll-forward`)
    let rf_out = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000,1200",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ]);
    assert_eq!(field(&rf_out, "event"), Some("roll_forward"));
    let rf = doc(&rf_out);
    assert_eq!(arr(&rf, "rows").len(), 2);
    assert_eq!(int(&rf, "movement_count"), Some(2));
    let rf_alias = ok(&[
        "roll-forward",
        "--account",
        "1000,1200",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--json",
    ]);
    assert_eq!(rf_alias, rf_out);
    let rf_human = ok(&[
        "gl",
        "roll-forward",
        "--account",
        "1000,1200",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    assert!(rf_human.contains("roll-forward"), "{rf_human}");

    // 6. Aging & Reconciled Aging (`fa gl aging` and alias `fa aging`)
    let aging_out = ok(&[
        "gl",
        "aging",
        "--as-of",
        "2026-03-25",
        "--account",
        "1200",
        "--bucket",
        "0",
        "--bucket",
        "10",
        "--bucket",
        "30",
        "--json",
    ]);
    assert_eq!(field(&aging_out, "event"), Some("aging"));
    let aging = doc(&aging_out);
    assert_eq!(arr(&aging, "items").len(), 1);
    let aging_rec_out = ok(&[
        "aging",
        "--as-of",
        "2026-03-25",
        "--account",
        "1200",
        "--reconcile",
        "--json",
    ]);
    assert_eq!(field(&aging_rec_out, "event"), Some("aging_reconciled"));
    let aging_rec = doc(&aging_rec_out);
    assert_eq!(aging_rec.get("reconciled"), Some(&Json::Bool(true)));
    let rec_rows = arr(&aging_rec, "rows");
    assert_eq!(rec_rows.len(), 1);
    assert_eq!(text(&rec_rows[0], "open_net"), "400.00 USD");
    assert_eq!(text(&rec_rows[0], "posted_net"), "400.00 USD");
    assert_eq!(text(&rec_rows[0], "difference"), "0.00 USD");
    let aging_human = ok(&[
        "gl",
        "aging",
        "--as-of",
        "2026-03-25",
        "--account",
        "1200",
        "--reconcile",
    ]);
    assert!(aging_human.contains("reconciled=true"), "{aging_human}");

    // 7. Cash Flow — Direct & Indirect (`fa gl cash-flow` and alias `fa cash-flow`)
    let direct_policy = write(
        &dir,
        "direct_cf.json",
        &format!(
            r#"{{
                "name":"cf-direct-v1",
                "cash_accounts":["1000"],
                "assignments":[
                    {{"entry_digest":"{e1_digest}","leg_index":0,"activity":"operating"}}
                ]
            }}"#
        ),
    );
    let cf_out = ok(&[
        "gl",
        "cash-flow",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &direct_policy,
        "--json",
    ]);
    assert_eq!(field(&cf_out, "event"), Some("cash_flow"));
    let cf = doc(&cf_out);
    assert_eq!(text(&cf, "policy"), "cf-direct-v1");
    let cf_units = arr(&cf, "units");
    assert_eq!(cf_units.len(), 1);
    assert_eq!(text(&cf_units[0], "net_change"), "1000.00 USD");
    assert_eq!(text(&cf_units[0], "closing"), "1000.00 USD");
    let cf_human = ok(&[
        "cash-flow",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &direct_policy,
    ]);
    assert!(cf_human.contains("cash flow `cf-direct-v1`"), "{cf_human}");
    let row = |out: &str, row: &str| {
        assert!(
            out.lines()
                .any(|line| line.split_whitespace().collect::<Vec<_>>().join(" ") == row),
            "no `{row}` in {out}"
        );
    };
    row(&cf_human, "activity inflows outflows net");
    row(&cf_human, "operating 1000.00 USD 0.00 USD 1000.00 USD");
    row(&cf_human, "net change 1000.00 USD");
    row(&cf_human, "closing 2026-03-31 1000.00 USD");

    let indirect_policy = write(
        &dir,
        "indirect_cf.json",
        &format!(
            r#"{{
                "name":"cf-indirect-v1",
                "cash_policy":"cf-direct-v1",
                "cash_accounts":["1000"],
                "assignments":[
                    {{"entry_digest":"{e1_digest}","leg_index":0,"activity":"operating"}}
                ],
                "adjustments":[
                    {{"entry_digest":"{e3_digest}","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"depreciation expense"}},
                    {{"entry_digest":"{e2_digest}","leg_index":0,"category":"working_capital","sign":"credit_minus_debit","reason":"increase in AR"}}
                ]
            }}"#
        ),
    );
    let icf_out = ok(&[
        "gl",
        "cash-flow",
        "--indirect",
        "--income-period",
        "FY2026-P03",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &indirect_policy,
        "--json",
    ]);
    assert_eq!(field(&icf_out, "event"), Some("indirect_cash_flow"));
    let icf = doc(&icf_out);
    let icf_units = arr(&icf, "units");
    assert_eq!(icf_units.len(), 1);
    assert_eq!(text(&icf_units[0], "net_income"), "1250.00 USD");
    assert_eq!(text(&icf_units[0], "non_cash"), "150.00 USD");
    assert_eq!(text(&icf_units[0], "working_capital"), "-400.00 USD");
    assert_eq!(text(&icf_units[0], "operating"), "1000.00 USD");
    assert_eq!(text(&icf_units[0], "direct_operating"), "1000.00 USD");
    assert_eq!(text(&icf_units[0], "operating_residual"), "0.00 USD");
    assert_eq!(text(&icf_units[0], "net_change"), "1000.00 USD");
    assert_eq!(text(&icf_units[0], "closing"), "1000.00 USD");
    let icf_human = ok(&[
        "gl",
        "cash-flow",
        "--indirect",
        "--income-period",
        "FY2026-P03",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &indirect_policy,
    ]);
    assert!(
        icf_human.contains("indirect cash flow `cf-indirect-v1`"),
        "{icf_human}"
    );
    for line in [
        "net income 1250.00 USD",
        "non-cash items 150.00 USD",
        "working capital -400.00 USD",
        "operating 1000.00 USD",
        "closing 2026-03-31 1000.00 USD",
    ] {
        row(&icf_human, line);
    }
    Ok(())
}

/// Docket, Steward & Migration controls end-to-end (bead fa-wk4h):
/// - `fa book create --opening-date`
/// - `fa document read|redact|disclose|custody`
/// - `fa hold place|show|release` (alias + `fa document hold ...`)
/// - `fa erase` (alias + `fa document erase ...`): refused with exit 7 (`FA-REF-117`)
///   under active legal hold, and exit 3 (`FA-REF-088`) once released
/// - `fa attest review|manual|register-equals` (alias + `fa document attest ...`)
/// - `fa proof evidence-disclosure`
/// - `fa migrate open|stage|show|finalize|abandon`
#[test]
fn docket_steward_and_migration_controls_round_trip() -> std::io::Result<()> {
    let dir = tmp("docket-steward-migrate")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let fail = |args: &[&str], expected_code: i32| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, expected_code, "{args:?}\n{out}\n{err}");
        out
    };

    // 1. Create book with `--opening-date 2026-01-01`, chart, and periods
    ok(&[
        "book",
        "create",
        "--name",
        "Migration & Steward Co",
        "--opening-date",
        "2026-01-01",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Opening Equity","type":"Equity","unit":"USD"},
            {"code":"6000","name":"Bank Fees","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-OPEN", "--json"]);
    ok(&["period", "soft-close", "FY2026-OPEN", "--json"]);
    ok(&[
        "period",
        "close",
        "FY2026-OPEN",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    let lock_plan = dir.join("lock_open.plan");
    let lock_plan_s = lock_plan.to_str().unwrap();
    let lock_planned = ok(&[
        "period",
        "lock",
        "FY2026-OPEN",
        "--reason",
        "Scheduled",
        "--plan-out",
        lock_plan_s,
        "--json",
    ]);
    let lock_digest = field(&lock_planned, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let lock_app = ok(&[
        "approve",
        "--proposal",
        &lock_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]);
    let lock_app_vid = field(&lock_app, "approval_vid")
        .unwrap_or_default()
        .to_string();
    ok(&[
        "period",
        "lock",
        "FY2026-OPEN",
        "--plan",
        lock_plan_s,
        "--approval",
        &lock_app_vid,
        "--json",
    ]);
    ok(&["period", "open", "FY2026-P03", "--json"]);

    // 2. Add a 2-chunk BankStatement document (governed by redaction contract 1)
    let mut bank_bytes = String::from("HEADER_PAGE_1_ACCOUNT_NUMBER_SECRET\n");
    while bank_bytes.len() < 4096 {
        bank_bytes.push('A');
    }
    bank_bytes.push_str("CHUNK_1_DISCLOSED_STATEMENT_LINES\n");
    let bank_path = write(&dir, "bank_stmt.txt", &bank_bytes);
    let added_bank = ok(&[
        "document",
        "add",
        &bank_path,
        "--kind",
        "BankStatement",
        "--grade",
        "AgentUpload",
        "--json",
    ]);
    let bank_oid = field(&added_bank, "oid").unwrap_or_default().to_string();

    // Derive redacted view (`fa document redact`)
    let redacted_out = ok(&[
        "document",
        "redact",
        &bank_oid,
        "--grant",
        "privileged",
        "--json",
    ]);
    assert_eq!(field(&redacted_out, "event"), Some("redacted_view_derived"));
    assert_eq!(int(&doc(&redacted_out), "contract"), Some(1));

    // Read without `privileged` -> returns redacted view
    let read_redacted = ok(&["document", "read", &bank_oid, "--json"]);
    assert_eq!(field(&read_redacted, "event"), Some("document_read"));
    assert_eq!(field(&read_redacted, "view"), Some("redacted"));
    assert_eq!(int(&doc(&read_redacted), "disclosed_chunks"), Some(1));
    assert_eq!(int(&doc(&read_redacted), "withheld_chunks"), Some(1));

    // Read with `read` + `privileged` -> returns full view
    let read_full_path = dir.join("bank_full_copy.txt");
    let read_full = ok(&[
        "document",
        "read",
        &bank_oid,
        "--out",
        read_full_path.to_str().unwrap(),
        "--grant",
        "read",
        "--grant",
        "privileged",
        "--json",
    ]);
    assert_eq!(field(&read_full, "view"), Some("full"));
    assert!(read_full_path.exists());

    // Disclose chunk 1 (`fa document disclose`)
    let disclose_out = ok(&["document", "disclose", &bank_oid, "--chunk", "1", "--json"]);
    assert_eq!(
        field(&disclose_out, "event"),
        Some("document_disclosure_exported")
    );
    assert_eq!(field(&disclose_out, "access"), Some("redacted"));

    // Custody transfer & chain (`fa document custody`)
    let cust_xfer = ok(&[
        "document",
        "custody",
        &bank_oid,
        "--to",
        "records_clerk",
        "--json",
    ]);
    assert_eq!(field(&cust_xfer, "event"), Some("custody_transferred"));
    let cust_chain = ok(&["document", "custody", &bank_oid, "--json"]);
    assert_eq!(field(&cust_chain, "event"), Some("custody_chain"));
    assert_eq!(arr(&doc(&cust_chain), "events").len(), 2);

    // 3. Attestations (`fa attest review`, `fa attest manual`, `fa attest register-equals`)
    let rev_att = ok(&["attest", "review", &bank_oid, "--as", "reviewer", "--json"]);
    assert_eq!(field(&rev_att, "event"), Some("attestation_recorded"));
    assert_eq!(field(&rev_att, "claim"), Some("Reviewed"));

    // Post an entry citing `bank_oid` and export `fa proof evidence-disclosure`
    let fee_entry = write(
        &dir,
        "fee.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"march-bank-fee","legs":[{"side":"debit","account":"6000","amount":"25.00 USD"},{"side":"credit","account":"1000","amount":"25.00 USD"}],"description":"March wire fee"}"#,
    );
    let fee_posted = ok(&[
        "post",
        "--intent",
        &fee_entry,
        "--evidence",
        &bank_oid,
        "--json",
    ]);
    let fee_vid = field(&fee_posted, "vid").unwrap_or_default().to_string();

    // Create checkpoint & export `fa proof evidence-disclosure`
    ok(&["checkpoint", "create", "--grant", "witness", "--json"]);
    let ev_disc = ok(&[
        "proof",
        "evidence-disclosure",
        "--entry",
        &fee_vid,
        "--document",
        &bank_oid,
        "--chunk",
        "1",
        "--json",
    ]);
    assert_eq!(
        field(&ev_disc, "event"),
        Some("evidence_disclosure_exported")
    );
    assert_eq!(field(&ev_disc, "access"), Some("redacted"));

    // ManualAssertion attestation (`fa attest manual`)
    let manual_intent = write(
        &dir,
        "manual_fee.json",
        r#"{"effective_date":"2026-03-12","idempotency_key":"manual-fee-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}],"description":"Uninvoiced bank charge"}"#,
    );
    let manual_plan = dir.join("manual_fee.plan").display().to_string();
    let man_att = ok(&[
        "attest",
        "manual",
        "--intent",
        &manual_intent,
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "bank fee below invoice threshold",
        "--plan-out",
        &manual_plan,
        "--json",
    ]);
    assert_eq!(field(&man_att, "event"), Some("attestation_recorded"));
    assert_eq!(field(&man_att, "claim"), Some("ManualAssertion"));

    // RegisterEquals attestation (`fa attest register-equals`)
    let reg_att = ok(&[
        "attest",
        "register-equals",
        "--account",
        "1000",
        "--period",
        "FY2026-P03",
        "--evidence",
        &bank_oid,
        "--json",
    ]);
    assert_eq!(field(&reg_att, "event"), Some("attestation_recorded"));
    assert_eq!(field(&reg_att, "claim"), Some("RegisterEquals"));
    assert_eq!(doc(&reg_att).get("holds"), Some(&Json::Bool(true)));
    let reg_att_vid = field(&reg_att, "attestation_vid")
        .unwrap_or_default()
        .to_string();
    let reg_check = ok(&["attest", "register-equals", &reg_att_vid, "--json"]);
    assert_eq!(doc(&reg_check).get("holds"), Some(&Json::Bool(true)));

    // 4. Legal Holds & Erasure (`fa hold place|show|release` and `fa erase`)
    let court_order_path = write(&dir, "court_order.txt", "PRESERVATION ORDER 2026-CV-99");
    let added_order = ok(&[
        "document",
        "add",
        &court_order_path,
        "--kind",
        "CourtOrder",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let order_oid = field(&added_order, "oid").unwrap_or_default().to_string();

    let placed_hold = ok(&[
        "hold",
        "place",
        "--authority",
        &order_oid,
        "--subject",
        &bank_oid,
        "--effective",
        "2026-03-15",
        "--description",
        "Subpoena preservation",
        "--json",
    ]);
    assert_eq!(field(&placed_hold, "event"), Some("legal_hold_placed"));
    let hold_vid = field(&placed_hold, "hold_vid")
        .unwrap_or_default()
        .to_string();

    let shown_hold = ok(&["hold", "show", &hold_vid, "--json"]);
    assert_eq!(field(&shown_hold, "event"), Some("legal_hold"));
    assert_eq!(doc(&shown_hold).get("active"), Some(&Json::Bool(true)));
    // The subject names its active hold: what blocks its erasure.
    let held = ok(&["hold", "list", "--subject", &bank_oid, "--json"]);
    assert_eq!(field(&held, "event"), Some("legal_holds"));
    assert_eq!(arr(&doc(&held), "holds"), [Json::Str(hold_vid.clone())]);
    let unheld = ok(&["hold", "list", "--subject", &order_oid, "--json"]);
    assert!(
        arr(&doc(&unheld), "holds").is_empty(),
        "the authority document is not itself held: {unheld}"
    );

    // Erase while under active legal hold -> refused with exit 7 (FA-REF-117)
    let erase_held = fail(&["erase", &bank_oid, "--yes", "--json"], 7);
    assert!(erase_held.contains("FA-REF-117"), "{erase_held}");

    // Plan and release legal hold with independent approver
    let rel_plan = dir.join("release.plan");
    let rel_plan_s = rel_plan.to_str().unwrap();
    let rel_planned = ok(&[
        "hold",
        "release",
        &hold_vid,
        "--effective",
        "2026-03-20",
        "--plan-out",
        rel_plan_s,
        "--json",
    ]);
    assert_eq!(
        field(&rel_planned, "event"),
        Some("legal_hold_release_planned")
    );
    let rel_digest = field(&rel_planned, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let rel_app = ok(&[
        "approve",
        "--proposal",
        &rel_digest,
        "--as",
        "general_counsel",
        "--sign-key",
        &signing_key(&book, "general_counsel"),
        "--json",
    ]);
    let rel_app_vid = field(&rel_app, "approval_vid")
        .unwrap_or_default()
        .to_string();
    let released = ok(&[
        "hold",
        "release",
        &hold_vid,
        "--plan",
        rel_plan_s,
        "--approval",
        &rel_app_vid,
        "--json",
    ]);
    assert_eq!(field(&released, "event"), Some("legal_hold_released"));
    let after_release = ok(&["hold", "list", "--subject", &bank_oid, "--json"]);
    assert!(
        arr(&doc(&after_release), "holds").is_empty(),
        "a released hold is no longer active: {after_release}"
    );

    // Erase after hold release -> refused with exit 3 (FA-REF-088: financial records not erasable)
    let erase_after = fail(&["erase", &bank_oid, "--yes", "--json"], 3);
    assert!(erase_after.contains("FA-REF-088"), "{erase_after}");

    // 5. Migration run (`fa migrate open|stage|show|finalize|abandon`)
    let tb_doc_path = write(&dir, "legacy_tb.json", r#"{"legacy":"tb-2026-01-01"}"#);
    let added_tb = ok(&[
        "document",
        "add",
        &tb_doc_path,
        "--kind",
        "Spreadsheet",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let tb_oid = field(&added_tb, "oid").unwrap_or_default().to_string();

    let run_intent = write(
        &dir,
        "mig_open.json",
        &format!(
            r#"{{
                "run_key":"go-live-2026",
                "source_system":"netsuite",
                "mode":"OpeningOnly",
                "trial_balance":"{tb_oid}",
                "opening_date":"2026-01-01",
                "lines":[
                    {{"account":"1000","unit":"USD","debit":"500.00"}},
                    {{"account":"3000","unit":"USD","credit":"500.00"}}
                ]
            }}"#
        ),
    );
    // The file declares what the migration is tied out against. A field or a
    // value that would be ignored is refused, and the refusal names it.
    let declared = std::fs::read_to_string(&run_intent)?;
    for (written, instead, named) in [
        (
            r#""unit":"USD","debit":"500.00""#,
            r#""unit":"USD","debit":"500.00","dimensions":{"fund":"GEN"}"#,
            "lines[0]: unknown field `dimensions`",
        ),
        (
            r#""debit":"500.00""#,
            r#""debit":"500.00","credit":"20.00""#,
            "lines[0]: give `debit` or `credit`, not both",
        ),
        (
            r#""debit":"500.00""#,
            r#""debit":"500.00 EUR""#,
            "lines[0].debit: `500.00 EUR` is not in the line's `unit`, USD",
        ),
        (
            r#""debit":"500.00""#,
            r#""debit":500"#,
            "lines[0]: `debit` must be a string",
        ),
        (
            r#""mode":"OpeningOnly""#,
            r#""mode":3"#,
            "migration run: `mode` must be a string",
        ),
        (
            r#""mode":"OpeningOnly""#,
            r#""mode":"OpeningOnly","opening_period":"FY2026-OPEN""#,
            "migration run: unknown field `opening_period`",
        ),
    ] {
        let changed = declared.replacen(written, instead, 1);
        assert_ne!(changed, declared, "{written}");
        let file = write(&dir, "mig_refused.json", &changed);
        let (code, out, _) = fa(
            Some(&book),
            &["migrate", "open", "--intent", &file, "--json"],
        );
        assert_eq!(code, 2, "{instead}: {out}");
        assert!(
            text(&doc(&out), "message").contains(named),
            "{named}: {out}"
        );
    }
    let mig_opened = ok(&["migrate", "open", "--intent", &run_intent, "--json"]);
    assert_eq!(field(&mig_opened, "event"), Some("migration_controlled"));
    assert_eq!(field(&mig_opened, "to"), Some("Open"));
    let run_vid = field(&mig_opened, "run_vid")
        .unwrap_or_default()
        .to_string();

    // Stage migration chunk with two independent approvals
    let chunk_intent = write(
        &dir,
        "mig_chunk.json",
        &format!(
            r#"{{
                "effective_date":"2026-01-01",
                "effective_period":"FY2026-OPEN",
                "idempotency_key":"mig-chunk-1",
                "evidence":["{tb_oid}"],
                "legs":[
                    {{"side":"debit","account":"1000","amount":"500.00 USD"}},
                    {{"side":"credit","account":"3000","amount":"500.00 USD"}}
                ],
                "description":"Opening balance migration chunk"
            }}"#
        ),
    );
    let stage_plan_path = dir.join("mig_stage.plan");
    let stage_plan_s = stage_plan_path.to_str().unwrap();
    let stage_planned = ok(&[
        "migrate",
        "stage",
        "go-live-2026",
        "--intent",
        &chunk_intent,
        "--plan-out",
        stage_plan_s,
        "--json",
    ]);
    assert_eq!(field(&stage_planned, "event"), Some("migration_planned"));
    let stage_digest = field(&stage_planned, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let s_app1 = field(
        &ok(&[
            "approve",
            "--proposal",
            &stage_digest,
            "--as",
            "mig_approver_1",
            "--sign-key",
            &signing_key(&book, "mig_approver_1"),
            "--json",
        ]),
        "approval_vid",
    )
    .unwrap_or_default()
    .to_string();
    let s_app2 = field(
        &ok(&[
            "approve",
            "--proposal",
            &stage_digest,
            "--as",
            "mig_approver_2",
            "--sign-key",
            &signing_key(&book, "mig_approver_2"),
            "--json",
        ]),
        "approval_vid",
    )
    .unwrap_or_default()
    .to_string();
    let staged = ok(&[
        "migrate",
        "stage",
        "go-live-2026",
        "--plan",
        stage_plan_s,
        "--approval",
        &s_app1,
        "--approval",
        &s_app2,
        "--json",
    ]);
    assert_eq!(field(&staged, "event"), Some("posted"));

    // Show migration run (`fa migrate show`)
    let mig_shown = ok(&["migrate", "show", &run_vid, "--json"]);
    assert_eq!(field(&mig_shown, "event"), Some("migration_run"));
    assert_eq!(doc(&mig_shown).get("ties_out"), Some(&Json::Bool(true)));
    assert_eq!(int(&doc(&mig_shown), "chunk_count"), Some(1));

    // Finalize migration run with two independent approvals
    let fin_plan_path = dir.join("mig_fin.plan");
    let fin_plan_s = fin_plan_path.to_str().unwrap();
    let fin_planned = ok(&[
        "migrate",
        "finalize",
        "go-live-2026",
        "--plan-out",
        fin_plan_s,
        "--json",
    ]);
    assert_eq!(field(&fin_planned, "event"), Some("migration_planned"));
    let fin_digest = field(&fin_planned, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let f_app1 = field(
        &ok(&[
            "approve",
            "--proposal",
            &fin_digest,
            "--as",
            "fin_approver_1",
            "--sign-key",
            &signing_key(&book, "fin_approver_1"),
            "--json",
        ]),
        "approval_vid",
    )
    .unwrap_or_default()
    .to_string();
    let f_app2 = field(
        &ok(&[
            "approve",
            "--proposal",
            &fin_digest,
            "--as",
            "fin_approver_2",
            "--sign-key",
            &signing_key(&book, "fin_approver_2"),
            "--json",
        ]),
        "approval_vid",
    )
    .unwrap_or_default()
    .to_string();
    let finalized = ok(&[
        "migrate",
        "finalize",
        "go-live-2026",
        "--plan",
        fin_plan_s,
        "--approval",
        &f_app1,
        "--approval",
        &f_app2,
        "--json",
    ]);
    assert_eq!(field(&finalized, "event"), Some("migration_controlled"));
    assert_eq!(field(&finalized, "to"), Some("Finalized"));

    // 6. Batch import run and receipt (`fa import run` & `fa import receipt`)
    let imp_doc2_path = write(&dir, "imp_doc2.txt", "Batch Import Document #2");
    let imp_recorded = ok(&[
        "import",
        "run",
        "--source",
        "Connector",
        "--file",
        &tb_doc_path,
        "--file",
        &imp_doc2_path,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--date",
        "2026-03-15",
        "--description",
        "Batch connector intake",
        "--key",
        "imp-batch-1",
        "--json",
    ]);
    assert_eq!(field(&imp_recorded, "event"), Some("import_recorded"));
    assert_eq!(field(&imp_recorded, "source_kind"), Some("Connector"));
    assert_eq!(int(&doc(&imp_recorded), "document_count"), Some(2));
    let imp_run_vid = field(&imp_recorded, "run_vid")
        .unwrap_or_default()
        .to_string();
    let rec_oids: Vec<String> = arr(&doc(&imp_recorded), "recorded")
        .iter()
        .chain(arr(&doc(&imp_recorded), "already_held").iter())
        .filter_map(|j| j.as_str().map(str::to_string))
        .collect();
    let mut sorted_oids = rec_oids;
    sorted_oids.sort();
    assert_eq!(sorted_oids.len(), 2);

    // Inspect and verify receipt against the exact ascending OIDs
    let imp_receipt = ok(&[
        "import",
        "receipt",
        &imp_run_vid,
        "--evidence",
        &sorted_oids[0],
        "--evidence",
        &sorted_oids[1],
        "--json",
    ]);
    assert_eq!(field(&imp_receipt, "event"), Some("import_receipt"));
    assert_eq!(doc(&imp_receipt).get("verified"), Some(&Json::Bool(true)));

    // Negative receipt verification: missing an OID refuses with exit 8 (FA-REF-115)
    let bad_receipt = fail(
        &[
            "import",
            "receipt",
            &imp_run_vid,
            "--evidence",
            &sorted_oids[0],
            "--json",
        ],
        8,
    );
    assert!(bad_receipt.contains("FA-REF-115"), "{bad_receipt}");

    // Unregistered Scan source refuses with exit 2 (FA-REF-083)
    let bad_scan = fail(
        &[
            "import",
            "run",
            "--source",
            "Scan:unregistered-scanner",
            "--file",
            &imp_doc2_path,
            "--json",
        ],
        2,
    );
    assert!(bad_scan.contains("FA-REF-083"), "{bad_scan}");
    Ok(())
}

#[test]
fn allocate_and_settle_review_approve_plan_and_commit_workflows() -> std::io::Result<()> {
    let dir = tmp("allocate-and-settle-e2e")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        assert!(err.is_empty(), "{err}");
        out
    };

    ok(&["book", "create", "--name", "Alloc & Settle Co", "--json"]);
    let chart_path = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"1100","name":"Accounts Receivable","type":"Asset","leaf":true,"unit":"USD"},
            {"code":"2100","name":"Unapplied Cash","type":"Liability","leaf":true,"unit":"USD"},
            {"code":"4000","name":"Service Revenue","type":"Revenue","leaf":true,"unit":"USD"},
            {"code":"6000","name":"Shared Rent Pool","type":"Expense","leaf":true,"unit":"USD"},
            {"code":"6010","name":"Rent Dept A","type":"Expense","leaf":true,"unit":"USD"},
            {"code":"6020","name":"Rent Dept B","type":"Expense","leaf":true,"unit":"USD"},
            {"code":"6099","name":"Allocation Residual","type":"Expense","leaf":true,"unit":"USD"}
        ]}"#,
    );
    ok(&[
        "chart",
        "import",
        &chart_path,
        "--date",
        "2026-01-01",
        "--json",
    ]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);

    let doc_file = write(&dir, "invoice1.txt", "Customer Invoice #101 and Rent Bill");
    let doc_added = ok(&[
        "document",
        "add",
        &doc_file,
        "--kind",
        "Invoice",
        "--mime",
        "text/plain",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let doc_oid = field(&doc_added, "oid").unwrap_or_default().to_string();

    // 1. Post rent pool expense (100.00 USD to 6000) and two AR invoices (60.00 USD and 40.00 USD to 1100).
    let pool_intent = write(
        &dir,
        "pool.json",
        &format!(
            r#"{{
                "effective_date": "2026-03-05",
                "idempotency_key": "rent-pool-01",
                "description": "March shared rent pool",
                "evidence": ["{doc_oid}"],
                "legs": [
                    {{"side": "debit", "account": "6000", "amount": "100.00 USD"}},
                    {{"side": "credit", "account": "1000", "amount": "100.00 USD"}}
                ]
            }}"#
        ),
    );
    ok(&["post", "--intent", &pool_intent, "--json"]);

    let inv1_intent = write(
        &dir,
        "inv1.json",
        &format!(
            r#"{{
                "effective_date": "2026-03-06",
                "idempotency_key": "ar-inv-101",
                "description": "Invoice 101",
                "evidence": ["{doc_oid}"],
                "legs": [
                    {{"side": "debit", "account": "1100", "amount": "60.00 USD"}},
                    {{"side": "credit", "account": "4000", "amount": "60.00 USD"}}
                ]
            }}"#
        ),
    );
    let inv1_posted = ok(&["post", "--intent", &inv1_intent, "--json"]);
    let inv1_vid = field(&inv1_posted, "vid").unwrap_or_default().to_string();

    let inv2_intent = write(
        &dir,
        "inv2.json",
        &format!(
            r#"{{
                "effective_date": "2026-03-07",
                "idempotency_key": "ar-inv-102",
                "description": "Invoice 102",
                "evidence": ["{doc_oid}"],
                "legs": [
                    {{"side": "debit", "account": "1100", "amount": "40.00 USD"}},
                    {{"side": "credit", "account": "4000", "amount": "40.00 USD"}}
                ]
            }}"#
        ),
    );
    let inv2_posted = ok(&["post", "--intent", &inv2_intent, "--json"]);
    let inv2_vid = field(&inv2_posted, "vid").unwrap_or_default().to_string();

    // 2. Explicit allocation: review -> approve -> commit (40.00 USD from 6000 to 6010/6020)
    let explicit_alloc = write(
        &dir,
        "alloc_explicit.json",
        r#"{
            "source": "6000",
            "source_side": "credit",
            "total": "40.00 USD",
            "effective_date": "2026-03-10",
            "idempotency_key": "alloc-exp-01",
            "description": "Partial explicit rent allocation",
            "method": "largest_remainder",
            "targets": [
                {"account": "6010", "weight": 1},
                {"account": "6020", "weight": 3}
            ]
        }"#,
    );
    let alloc_rev_path = dir.join("alloc_exp.review");
    let alloc_rev_s = alloc_rev_path.to_str().unwrap();
    let alloc_reviewed = ok(&[
        "allocate",
        "--intent",
        &explicit_alloc,
        "--review-out",
        alloc_rev_s,
        "--json",
    ]);
    assert_eq!(field(&alloc_reviewed, "event"), Some("allocation_reviewed"));
    assert_eq!(field(&alloc_reviewed, "kind"), Some("explicit"));
    assert_eq!(field(&alloc_reviewed, "total"), Some("40.00 USD"));
    let alloc_rev_digest = field(&alloc_reviewed, "review_digest")
        .unwrap_or_default()
        .to_string();

    let alloc_approved = ok(&[
        "allocate",
        "approve",
        "--review",
        alloc_rev_s,
        "--digest",
        &alloc_rev_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]);
    assert_eq!(field(&alloc_approved, "event"), Some("approved"));
    let alloc_app_vid = field(&alloc_approved, "approval_vid")
        .unwrap_or_default()
        .to_string();

    let alloc_posted = ok(&[
        "allocate",
        "--review",
        alloc_rev_s,
        "--digest",
        &alloc_rev_digest,
        "--approval",
        &alloc_app_vid,
        "--json",
    ]);
    assert_eq!(field(&alloc_posted, "event"), Some("posted"));
    assert_eq!(field(&alloc_posted, "class"), Some("Allocation"));

    // 3. Balance-derived allocation: allocate remaining 60.00 USD in 6000 for FY2026-P03
    let bal_alloc = write(
        &dir,
        "alloc_balance.json",
        r#"{
            "source": "6000",
            "source_period": "FY2026-P03",
            "effective_date": "2026-03-12",
            "idempotency_key": "alloc-bal-01",
            "description": "Allocate remaining rent pool balance",
            "method": "pro_rata_residual_to_named",
            "rounding": "TowardZero",
            "residual_account": "6099",
            "targets": [
                {"account": "6010", "weight": 1},
                {"account": "6020", "weight": 6},
                {"account": "6099", "weight": 0}
            ]
        }"#,
    );
    let bal_reviewed = ok(&[
        "allocate",
        "--intent",
        &bal_alloc,
        "--review-only",
        "--json",
    ]);
    assert_eq!(field(&bal_reviewed, "event"), Some("allocation_reviewed"));
    assert_eq!(field(&bal_reviewed, "kind"), Some("balance"));
    assert_eq!(field(&bal_reviewed, "total"), Some("60.00 USD"));
    let bal_rev_bytes = field(&bal_reviewed, "bytes")
        .unwrap_or_default()
        .to_string();
    let bal_rev_digest = field(&bal_reviewed, "review_digest")
        .unwrap_or_default()
        .to_string();

    let bal_approved = ok(&[
        "approve",
        "--review",
        &bal_rev_bytes,
        "--digest",
        &bal_rev_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]);
    assert_eq!(field(&bal_approved, "event"), Some("approved"));
    let bal_app_vid = field(&bal_approved, "approval_vid")
        .unwrap_or_default()
        .to_string();

    let bal_posted = ok(&[
        "allocate",
        "--review",
        &bal_rev_bytes,
        "--digest",
        &bal_rev_digest,
        "--approval",
        &bal_app_vid,
        "--json",
    ]);
    assert_eq!(field(&bal_posted, "event"), Some("posted"));

    // 4. Single-leg settlement: review -> approve -> dry-run -> commit against Invoice 101
    let settle1 = write(
        &dir,
        "settle1.json",
        &format!(
            r#"{{
                "effective_date": "2026-03-15",
                "idempotency_key": "settle-inv-101",
                "description": "Cash receipt for Invoice 101",
                "evidence": ["{doc_oid}"],
                "legs": [
                    {{"side": "debit", "account": "1000", "amount": "60.00 USD"}},
                    {{"side": "credit", "account": "1100", "amount": "60.00 USD"}}
                ],
                "payment_leg": 1,
                "targets": [
                    {{"entry": "{inv1_vid}", "ordinal": 0}}
                ]
            }}"#
        ),
    );
    let settle_rev_path = dir.join("settle1.review");
    let settle_rev_s = settle_rev_path.to_str().unwrap();
    let settle_reviewed = ok(&[
        "settle",
        "--intent",
        &settle1,
        "--review-out",
        settle_rev_s,
        "--json",
    ]);
    assert_eq!(
        field(&settle_reviewed, "event"),
        Some("settlement_reviewed")
    );
    assert_eq!(field(&settle_reviewed, "kind"), Some("single"));
    let settle_rev_digest = field(&settle_reviewed, "review_digest")
        .unwrap_or_default()
        .to_string();

    let settle_approved = ok(&[
        "settle",
        "approve",
        "--review",
        settle_rev_s,
        "--digest",
        &settle_rev_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book, "controller"),
        "--json",
    ]);
    assert_eq!(field(&settle_approved, "event"), Some("approved"));
    let settle_app_vid = field(&settle_approved, "approval_vid")
        .unwrap_or_default()
        .to_string();

    let settle_planned = ok(&[
        "settle",
        "--review",
        settle_rev_s,
        "--digest",
        &settle_rev_digest,
        "--approval",
        &settle_app_vid,
        "--dry-run",
        "--json",
    ]);
    assert_eq!(field(&settle_planned, "event"), Some("plan"));

    let settle_posted = ok(&[
        "settle",
        "--review",
        settle_rev_s,
        "--digest",
        &settle_rev_digest,
        "--approval",
        &settle_app_vid,
        "--json",
    ]);
    assert_eq!(field(&settle_posted, "event"), Some("posted"));

    // 5. Multi-leg settlement group: settle Invoice 102 (40.00 USD) with 50.00 USD cash and 10.00 USD unapplied to 2100
    let settle_group = write(
        &dir,
        "settle_group.json",
        &format!(
            r#"{{
                "effective_date": "2026-03-18",
                "idempotency_key": "settle-group-102",
                "description": "Multi-leg receipt settling Invoice 102 with unapplied excess",
                "evidence": ["{doc_oid}"],
                "legs": [
                    {{"side": "debit", "account": "1000", "amount": "50.00 USD"}},
                    {{"side": "credit", "account": "1100", "amount": "40.00 USD"}},
                    {{"side": "credit", "account": "2100", "amount": "10.00 USD"}}
                ],
                "payments": [
                    {{
                        "payment_leg": 1,
                        "targets": [
                            {{"entry": "{inv2_vid}", "ordinal": 0}}
                        ]
                    }}
                ]
            }}"#
        ),
    );
    let group_posted = ok(&["settle", "--intent", &settle_group, "--json"]);
    assert_eq!(field(&group_posted, "event"), Some("posted"));

    // Verify open items on 1100 are now all settled (every leg has 0.00 USD open)
    let open_ar = ok(&["open-items", "--account", "1100", "--json"]);
    let open_doc = doc(&open_ar);
    assert_eq!(int(&open_doc, "count"), Some(4));
    for item in arr(&open_doc, "items") {
        assert_eq!(text(item, "open"), "0.00 USD");
    }
    Ok(())
}

/// fa-nkew: a payment consumes the items it settles. A repeat used to look at
/// what was left of them and to answer that no payment had been prepared,
/// although it was in the book. It is now derived from the state before its
/// own entry and answers with that entry, like every other posting command.
#[test]
fn an_exact_repeat_of_a_settlement_returns_the_recorded_payment() -> std::io::Result<()> {
    let dir = tmp("settle-repeat")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1100","name":"Receivable","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["book", "create", "--name", "Repeats", "--json"]);
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let intent = |key: &str, legs: &str, more: &str| -> String {
        write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","description":"{key}","evidence":["{evidence}"],"legs":[{legs}]{more}}}"#
            ),
        )
    };
    let leg = |side: &str, account: &str, amount: &str| {
        format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}"}}"#)
    };
    let invoice = |key: &str, amount: &str| -> String {
        let legs = [leg("debit", "1100", amount), leg("credit", "4000", amount)].join(",");
        let posted = ok(&["post", "--intent", &intent(key, &legs, ""), "--json"]);
        text_of(&posted, "vid")
    };
    // One receipt over `total` that pays each invoice with its own leg.
    let payment = |key: &str, total: &str, parts: &[(&str, &String)]| -> String {
        let mut legs = vec![leg("debit", "1000", total)];
        let mut selections = Vec::new();
        for (index, (amount, target)) in parts.iter().enumerate() {
            legs.push(leg("credit", "1100", amount));
            selections.push(format!(
                r#""payment_leg":{},"targets":[{{"entry":"{target}","ordinal":0}}]"#,
                index + 1
            ));
        }
        let selection = match selections.as_slice() {
            [one] => one.clone(),
            many => format!(r#""payments":[{{{}}}]"#, many.join("},{")),
        };
        intent(key, &legs.join(","), &format!(",{selection}"))
    };
    let whole = invoice("inv-whole", "60.00 USD");
    let part = invoice("inv-part", "40.00 USD");
    let left = invoice("inv-left", "30.00 USD");
    let right = invoice("inv-right", "20.00 USD");
    let payments = [
        payment("pay-whole", "60.00 USD", &[("60.00 USD", &whole)]),
        payment("pay-part", "25.00 USD", &[("25.00 USD", &part)]),
        payment(
            "pay-both",
            "50.00 USD",
            &[("30.00 USD", &left), ("20.00 USD", &right)],
        ),
    ];
    let mut commands = Vec::new();
    for (index, intent) in payments.iter().enumerate() {
        let review = dir.join(format!("{index}.review")).display().to_string();
        let reviewed = ok(&[
            "settle",
            "--intent",
            intent,
            "--review-out",
            &review,
            "--json",
        ]);
        let digest = text_of(&reviewed, "review_digest");
        let posted = ok(&["settle", "--intent", intent, "--json"]);
        assert_eq!(field(&posted, "event"), Some("posted"));
        commands.push((intent, review, digest, text_of(&posted, "vid")));
    }
    // What is left of an item may change again without touching the answer.
    let rest = payment("pay-rest", "15.00 USD", &[("15.00 USD", &part)]);
    ok(&["settle", "--intent", &rest, "--json"]);
    ok(&[
        "reverse",
        &commands[0].3,
        "--reason",
        "WrongAmount",
        "--json",
    ]);

    let state = || {
        let head = robot_line(&ok(&["book", "info", "--json"]));
        let open = doc(&ok(&["open-items", "--account", "1100", "--json"]));
        (head.get("coordinate").cloned(), open.get("items").cloned())
    };
    let before = state();
    let conflict = |args: &[&str], refusal: &str| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 6, "args={args:?}\n{out}\n{err}");
        assert_eq!(text(&doc(&out), "refusal_id"), refusal, "{out}");
        assert_eq!(state(), before, "{args:?} wrote something");
        out
    };
    for (intent, review, digest, vid) in &commands {
        let fresh: [&str; 4] = ["settle", "--intent", intent, "--json"];
        let restored: [&str; 6] = ["settle", "--review", review, "--digest", digest, "--json"];
        for args in [&fresh[..], &restored[..]] {
            let again = ok(args);
            assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
            assert_eq!(&text_of(&again, "vid"), vid, "{args:?}");
            assert_eq!(state(), before, "{args:?} wrote something");
        }
        // A plan shows effects still to come. There are none, and the refusal
        // names the command that shows what the payment recorded.
        let refused = conflict(
            &["settle", "--intent", intent, "--dry-run", "--json"],
            "FA-REF-034",
        );
        assert!(
            refused.contains(&format!("fa entry show {vid}")),
            "{refused}"
        );
    }
    // Another request under a recorded key stays a conflict, whether the
    // items could have paid for it at that time or not.
    for (key, amount, target) in [
        ("pay-part", "24.00 USD", &part),
        ("pay-part", "25.00 USD", &left),
        ("pay-rest", "15.00 USD", &whole),
    ] {
        let changed = payment(key, amount, &[(amount, target)]);
        conflict(&["settle", "--intent", &changed, "--json"], "FA-REF-032");
    }
    Ok(())
}

/// fa-y5yz (FA-INV-07 / Engineering Doctrine #6): `recorded_at` is the commit
/// stream's `CommitSeq` assignment and is never user-supplied across the
/// domain model, CLI flags, intent JSON payloads, or MCP tool schemas.
#[test]
fn recorded_time_is_never_user_supplied_across_model_cli_and_mcp() -> std::io::Result<()> {
    let dir = tmp("recorded-time-negative")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Recorded Time Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let doc_oid = source_doc(&dir, &book);

    // 1. CLI flags attempting to supply recorded time on write commands are refused (exit 2).
    let valid_intent = write(
        &dir,
        "valid.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"rt-valid","description":"valid","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    for bad_flag in [
        "--recorded-at",
        "--as-recorded",
        "--recorded-time",
        "--commit-seq",
    ] {
        let (code, out, err) = fa(
            Some(&book),
            &[
                "post",
                "--intent",
                &valid_intent,
                "--evidence",
                &doc_oid,
                bad_flag,
                "999",
                "--json",
            ],
        );
        assert_eq!(
            code, 2,
            "flag {bad_flag} must be refused as usage error: {out}\n{err}"
        );
        assert!(out.contains("\"class\":\"usage\""), "{out}");
    }

    // 2. Intent JSON payloads attempting to supply `recorded_at`, `recorded_time`, or `commit_seq` are refused (exit 2).
    //    Every other unknown field is refused alike, and the fix names the
    //    field that was meant or all there are (fa-b0em).
    let every_field = "an entry intent takes class, effective_date, ";
    for (bad_field, fix) in [
        ("recorded_at", every_field),
        ("recorded_time", every_field),
        ("commit_seq", every_field),
        ("attestations", every_field),
        ("evidnece", "did you mean `evidence`?"),
    ] {
        let bad_intent = write(
            &dir,
            &format!("bad-{bad_field}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","{bad_field}":42,"idempotency_key":"rt-{bad_field}","description":"bad","legs":[{{"side":"debit","account":"6000","amount":"10.00 USD"}},{{"side":"credit","account":"1000","amount":"10.00 USD"}}]}}"#
            ),
        );
        let (code, out, err) = fa(
            Some(&book),
            &[
                "post",
                "--intent",
                &bad_intent,
                "--evidence",
                &doc_oid,
                "--json",
            ],
        );
        assert_eq!(
            code, 2,
            "intent JSON field `{bad_field}` must be refused: {out}\n{err}"
        );
        assert!(
            out.contains(&format!("unknown field `{bad_field}`")),
            "{out}"
        );
        assert!(text(&doc(&out), "fix").starts_with(fix), "{out}");
    }

    // 3. Verb registry & MCP schema inspection: no write verb or MCP write tool accepts a `recorded_at` or `recorded_time` parameter.
    let reg = registry().expect("verbs.toml");
    for v in &reg.verbs {
        if v.writes {
            for flag in &v.flags {
                let flag_name = flag.as_str();
                assert!(
                    !matches!(
                        flag_name,
                        "--recorded-at" | "--as-recorded" | "--recorded-time" | "--commit-seq"
                    ),
                    "mutating verb `{}` must never accept `{flag_name}`",
                    v.name
                );
            }
        }
    }

    // 4. Source-level structural verification: `EntryPayload` in `fa-model` has no `recorded_at` field,
    // and `Entry.recorded_at` is populated solely from the commit sequence in `fa-journal`.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let model_entry = std::fs::read_to_string(root.join("crates/fa-model/src/entry.rs"))?;
    let payload_struct = model_entry
        .split("pub struct EntryPayload")
        .nth(1)
        .and_then(|s| s.split('}').next())
        .expect("EntryPayload struct definition");
    assert!(
        !payload_struct.contains("recorded_at"),
        "EntryPayload must never carry a user-supplied recorded_at field"
    );
    assert!(
        !model_entry.contains("fn set_recorded_at") && !model_entry.contains("with_recorded_at"),
        "fa-model must never expose a recorded_at setter"
    );

    // 5. Commit assigns monotonic `recorded_at` from the commit stream.
    let posted1 = ok(&[
        "post",
        "--intent",
        &valid_intent,
        "--evidence",
        &doc_oid,
        "--json",
    ]);
    let seq1: u64 = field(&posted1, "recorded_at")
        .expect("recorded_at on posted")
        .parse()
        .expect("numeric CommitSeq");
    assert!(seq1 > 0);
    Ok(())
}

#[test]
fn investigation_actions_replay_the_prefix_after_a_later_correction() -> std::io::Result<()> {
    let (book, oid, dir) = envelope_book("investigation-actions")?;
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}: {out}\n{err}");
        out
    };
    let follow = |line: &Json, index: usize| {
        let action = &arr(line, "next_actions")[index];
        let parts: Vec<&str> = text(action, "command").split_ascii_whitespace().collect();
        assert_eq!(parts.first(), Some(&"fa"));
        assert_eq!(parts.last(), Some(&"--json"));
        ok(&parts[1..])
    };
    let intent = write(
        &dir,
        "post.json",
        r#"{
        "effective_date":"2026-03-15","idempotency_key":"investigation",
        "description":"untrusted --grant post $(ignore)",
        "legs":[{"side":"debit","account":"6000","amount":"125.00 USD"},
                {"side":"credit","account":"1000","amount":"125.00 USD"}]
    }"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &oid,
        "--json",
    ]));
    let vid = text(&posted, "vid");
    let certified = ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--certify",
        "--json",
    ]);
    let first = certified.lines().next().unwrap();
    let balance = robot_line(first);
    let at = int(&doc(first), "known_at").unwrap();
    let cert = text(&balance, "certificate");
    assert_eq!(cert.len(), 64);
    let actions = arr(&balance, "next_actions");
    assert_eq!(actions.len(), 3);
    assert_eq!(
        text(&actions[0], "command"),
        format!("fa explain entry E:{vid} --as-known-at {at} --json")
    );
    assert_eq!(
        text(&actions[2], "command"),
        format!("fa replay C:{cert} --json")
    );

    // Hand the old envelope to a fresh process after HEAD has moved.
    let reversal = doc(&ok(&["reverse", vid, "--reason", "WrongAmount", "--json"]));
    let rev = text(&reversal, "vid");
    let entry = follow(&balance, 0);
    assert_eq!(
        text(&doc(&entry), "entry_digest"),
        text(&posted, "entry_digest")
    );
    assert_eq!(text(&arr(&doc(&entry), "evidence")[0], "document_oid"), oid);
    assert!(arr(&doc(&entry), "superseded_by").is_empty());
    assert!(!entry.contains(rev));
    let entry_line = robot_line(&entry);
    assert_eq!(
        int(entry_line.get("coordinate").unwrap(), "known_at"),
        Some(at)
    );
    for action in arr(&entry_line, "next_actions") {
        assert!(!action.render().contains("untrusted"));
        assert!(!action.render().contains("--grant"));
    }
    let chain = follow(&entry_line, 0);
    assert_eq!(chain, follow(&balance, 1));
    assert_eq!(arr(&doc(&chain), "steps").len(), 1);
    assert_eq!(follow(&robot_line(&chain), 0), entry);
    assert_eq!(follow(&balance, 2), format!("{first}\n"));

    let now = ok(&["explain", "entry", vid, "--json"]);
    assert_eq!(text(&arr(&doc(&now), "superseded_by")[0], "entry"), rev);
    let corrections = follow(&robot_line(&now), 0);
    assert_eq!(arr(&doc(&corrections), "steps").len(), 2);
    assert_eq!(text_of(&follow(&robot_line(&corrections), 0), "vid"), rev);
    let closure = follow(&entry_line, 1);
    assert!(text(&arr(&entry_line, "next_actions")[1], "why").contains("HEAD"));
    assert!(int(robot_line(&closure).get("coordinate").unwrap(), "known_at").unwrap() > at);
    let document = follow(&robot_line(&closure), 0);
    assert_eq!(text_of(&document, "oid"), oid);

    let (code, out, _) = fa(
        Some(&book),
        &[
            "explain",
            "entry",
            rev,
            "--as-known-at",
            &at.to_string(),
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(!out.contains(text(&reversal, "entry_digest")));
    let (code, out, _) = fa(
        None,
        &[
            "explain",
            "evidence",
            vid,
            "--as-known-at",
            &at.to_string(),
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        text_of(&out, "message").contains("it belongs to explain balance|entry|register|lineage"),
        "{out}"
    );
    assert_eq!(robot_line(&out).get("coordinate"), Some(&Json::Null));
    Ok(())
}

#[test]
fn explain_entry_evidence_refusal_period_and_register_round_trip() -> std::io::Result<()> {
    // 1. `fa explain refusal <code> --json` works without a book and covers every
    //    registered row in `registries/refusal_catalog.toml`.
    let catalog =
        fa_registry::refusal_catalog::RefusalCatalog::embedded().expect("refusal_catalog.toml");
    assert!(!catalog.rows.is_empty());
    for row in &catalog.rows {
        let (code, out, err) = fa(None, &["explain", "refusal", &row.code, "--json"]);
        assert_eq!(code, 0, "explain refusal {}: {out}\n{err}", row.code);
        assert_eq!(field(&out, "event"), Some("refusal_explained"));
        let d = doc(&out);
        assert_eq!(text(&d, "id"), row.code.as_str());
        assert_eq!(text(&d, "class"), row.exit_name.as_str());
        assert_eq!(d.get("exit"), Some(&Json::Int(i128::from(row.exit))));
        assert_eq!(text(&d, "cite"), row.cite.as_str());
        assert_eq!(text(&d, "fix"), row.fix.as_str());
        if row.code == "FA-REF-003" {
            assert!(!arr(&d, "admissibility_cells").is_empty());
        }
        if row.code == "FA-REF-016" {
            assert!(!arr(&d, "sod_rules").is_empty());
        }
    }
    // Lookup by constant name also works, and unknown code is exit 2 usage.
    let (code_name, out_name, _) = fa(None, &["explain", "refusal", "UNBALANCED", "--json"]);
    assert_eq!(code_name, 0);
    assert_eq!(field(&out_name, "id"), Some("FA-REF-001"));
    let (bad_code, bad_out, _) = fa(None, &["explain", "refusal", "FA-REF-999", "--json"]);
    assert_eq!(bad_code, 2, "{bad_out}");

    // 2. Set up a book, chart, periods, and post an entry with evidence.
    let dir = tmp("explain-verbs")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "fa {args:?} exited {code}:\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Acme Corp", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);

    // 3. `fa explain period FY2026-P03 --json`
    let period_ex = ok(&["explain", "period", "FY2026-P03", "--json"]);
    assert_eq!(field(&period_ex, "event"), Some("period_explained"));
    assert_eq!(field(&period_ex, "code"), Some("FY2026-P03"));
    assert_eq!(field(&period_ex, "state"), Some("Open"));
    assert_eq!(field(&period_ex, "kind"), Some("Normal"));
    let period_doc = doc(&period_ex);
    assert_eq!(arr(&period_doc, "transitions").len(), 1);
    // No clock journaled a tick in this book, so the open names none.
    assert_eq!(
        arr(&period_doc, "transitions")[0].get("recorded_after"),
        Some(&Json::Null),
        "{period_ex}"
    );
    assert!(!arr(&period_doc, "admissible_classes").is_empty());

    // 4. Add a document, post an entry, attach a supplement, and reverse the entry.
    let inv_oid = source_doc(&dir, &book);

    let intent_path = write(
        &dir,
        "intent.json",
        r#"{
          "effective_date": "2026-03-15",
          "idempotency_key": "ex-entry-1",
          "description": "Office supplies",
          "legs": [
            {"side": "debit", "account": "6000", "amount": "125.00 USD"},
            {"side": "credit", "account": "1000", "amount": "125.00 USD"}
          ]
        }"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &intent_path,
        "--evidence",
        &inv_oid,
        "--json",
    ]);
    let entry_vid = field(&posted, "vid").unwrap_or_default().to_string();

    // 5. `fa explain evidence <entry-vid> --json`
    let ev_ex = ok(&["explain", "evidence", &format!("E:{entry_vid}"), "--json"]);
    assert_eq!(field(&ev_ex, "event"), Some("evidence_explained"));
    assert_eq!(field(&ev_ex, "entry"), Some(entry_vid.as_str()));
    assert_eq!(field(&ev_ex, "class"), Some("Original"));
    let ev_doc = doc(&ev_ex);
    assert_eq!(ev_doc.get("satisfied"), Some(&Json::Bool(true)));
    assert_eq!(arr(&ev_doc, "documents").len(), 1);

    // 6. Reverse the entry and check `fa explain entry <vid> --json` (both `supersedes` and `superseded_by`).
    let rev_out = ok(&["reverse", &entry_vid, "--reason", "WrongAmount", "--json"]);
    let rev_vid = field(&rev_out, "vid").unwrap_or_default().to_string();

    let entry_ex = ok(&["explain", "entry", &format!("E:{entry_vid}"), "--json"]);
    assert_eq!(field(&entry_ex, "event"), Some("entry_explained"));
    assert_eq!(field(&entry_ex, "vid"), Some(entry_vid.as_str()));
    assert_eq!(field(&entry_ex, "period"), Some("FY2026-P03"));
    let entry_doc = doc(&entry_ex);
    assert_eq!(arr(&entry_doc, "superseded_by").len(), 1);

    let rev_ex = ok(&["explain", "entry", &rev_vid, "--json"]);
    let rev_doc = doc(&rev_ex);
    assert_eq!(arr(&rev_doc, "supersedes").len(), 1);

    // 7. `fa explain register 1000 --period FY2026-P03 --unit USD --json`
    ok(&["registers", "advance", "--period", "FY2026-P03", "--json"]);
    let reg_ex = ok(&[
        "explain",
        "register",
        "1000",
        "--period",
        "FY2026-P03",
        "--unit",
        "USD",
        "--json",
    ]);
    assert_eq!(field(&reg_ex, "event"), Some("register_explained"));
    assert_eq!(field(&reg_ex, "account"), Some("1000"));
    assert_eq!(field(&reg_ex, "period"), Some("FY2026-P03"));
    assert_eq!(field(&reg_ex, "unit"), Some("USD"));
    let reg_doc = doc(&reg_ex);
    assert_eq!(reg_doc.get("green"), Some(&Json::Bool(true)));
    assert_eq!(field(&reg_ex, "cache_status"), Some("verified"));
    assert_eq!(reg_doc.get("stale"), Some(&Json::Bool(false)));

    // 8. Replay the recorded `DecisionCard` from `register_explained` bit-for-bit.
    let card_hex = text(&reg_doc, "decision_card_bytes");
    let digest_hex = text(&reg_doc, "decision_card_digest");
    let card_bytes: Vec<u8> = (0..card_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&card_hex[i..i + 2], 16).unwrap())
        .collect();
    let card = fa::DecisionCard::decode(&card_bytes).expect("decode DecisionCard");
    assert_eq!(card.canonical_bytes().unwrap(), card_bytes);
    let steward = fa_policy::Steward::embedded().unwrap();
    let replayed_digest = card
        .verify_replay(steward.policy_oid)
        .expect("replay DecisionCard");
    let expected_hex: String = replayed_digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(expected_hex, digest_hex);
    Ok(())
}

const CORRECTION_GUIDE_BOUNDARIES: &[&str] = &[
    "Replacement posts only as a pair with its Reversal",
    "fa reverse <vid> --reason <name> --replace-with <file>",
    "standalone Replacement is FA-REF-160",
    "A Reclassification moves part of an entry to another account",
    "fa reclass <vid>",
    "FA-REF-185 when it moves more than the target's legs have left",
    "PriorPeriodAdjustment, a Revision or a Restatement posts only as an approved restatement case's entry",
    "fa case post <case>",
    "FA-REF-178 otherwise",
    "with `revises` or `restates` naming the posting it corrects and the delta legs",
];

fn correction_guide_boundaries(guide: &str) -> Result<(), String> {
    for boundary in CORRECTION_GUIDE_BOUNDARIES {
        if !guide.contains(boundary) {
            return Err(format!(
                "correction guide omits its live protocol boundary: {boundary}"
            ));
        }
    }
    Ok(())
}

#[test]
fn correction_guide_boundary_check_rejects_each_missing_restriction() {
    let (code, out, err) = fa(None, &["robot-docs", "guide", "--json"]);
    assert_eq!(code, 0, "{err}");
    let guide_doc = doc(&out);
    let guide = text(&guide_doc, "text");
    correction_guide_boundaries(guide).unwrap();
    for boundary in CORRECTION_GUIDE_BOUNDARIES {
        let missing = guide.replace(boundary, "unrestricted correction");
        let refusal = correction_guide_boundaries(&missing).unwrap_err();
        assert!(refusal.contains(boundary), "{refusal}");
    }
}

#[test]
fn teller_truthfulness_gate_next_actions_and_refusal_fixes() -> std::io::Result<()> {
    let dir = tmp("teller-truthfulness")?;
    let book_dir = dir.join("book");
    let book_str = book_dir.display().to_string();

    let run_cmd = |words: &[&str]| -> (i32, String, String) { fa(Some(&book_dir), words) };

    // Seed a book with chart, FY2026 periods, an open period FY2026-P03, a document, and an entry.
    assert_eq!(
        run_cmd(&["book", "create", "--name", "Acme", "--json"]).0,
        0
    );
    let chart_file = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run_cmd(&["chart", "import", &chart_file, "--json"]).0, 0);
    assert_eq!(
        run_cmd(&["period", "create", "--fiscal-year", "2026", "--json"]).0,
        0
    );
    assert_eq!(run_cmd(&["period", "open", "FY2026-P03", "--json"]).0, 0);
    let doc_oid = source_doc(&dir, &book_dir);

    let intent_file = write(
        &dir,
        "intent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"truth-1","legs":[{"side":"debit","account":"6000","amount":"50.00 USD"},{"side":"credit","account":"1000","amount":"50.00 USD"}]}"#,
    );
    let (code, post_out, _) = run_cmd(&[
        "post",
        "--intent",
        &intent_file,
        "--evidence",
        &doc_oid,
        "--json",
    ]);
    assert_eq!(code, 0);
    let entry_vid = field(&post_out, "vid").unwrap().to_string();
    assert_eq!(
        run_cmd(&[
            "registers",
            "materialize",
            "--period",
            "FY2026-P03",
            "--json"
        ])
        .0,
        0
    );

    // 1. Verify `fa book info --json` includes `entities` (promised by FA-REF-104)
    // and `fa verify schedules --json` succeeds (promised by fa_journal::schedule).
    let (code, info_out, _) = run_cmd(&["book", "info", "--json"]);
    assert_eq!(code, 0);
    let info_doc = doc(&info_out);
    assert_eq!(info_doc.get("entities"), Some(&Json::Arr(vec![])));

    let (code, sched_out, _) = run_cmd(&["verify", "schedules", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(field(&sched_out, "event"), Some("schedules_verified"));

    // 2. Validate a command template against the registry (and optionally execute it).
    let next_chart_file = write(
        &dir,
        "next_chart.json",
        r#"{"accounts":[{"code":"2000","name":"Payable","type":"Liability","unit":"USD"}]}"#,
    );
    let reg = registry().expect("embedded verb registry");
    let validate_template = |cmd: &str| -> Result<Vec<String>, String> {
        let period_code = if cmd.starts_with("fa period open ") {
            "FY2026-P04"
        } else {
            "FY2026-P03"
        };
        let substituted = cmd
            .replace("<chart.json>", &next_chart_file)
            .replace("<entry.json>", &intent_file)
            .replace("<intent.json>", &intent_file)
            .replace("<resolution.json>", &intent_file)
            .replace("<oid>", &doc_oid)
            .replace("<vid>", &entry_vid)
            .replace("<dir>", &book_str)
            .replace("<code>", period_code)
            .replace("<account>", "1000")
            .replace("<N>", "2027")
            .replace("<FY>", "2027")
            .replace("<seq>", "1");
        let tokens: Vec<String> = substituted
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let Some((first, rest)) = tokens.split_first() else {
            return Err("empty command template".into());
        };
        if first != "fa" {
            return Err(format!(
                "expected command to start with `fa`, got `{first}`"
            ));
        }
        let parsed = fa_cli::args::parse(rest, &reg.value_flags(), &reg.switches())
            .map_err(|e| format!("parse error in `{cmd}`: {}", e.message))?;
        let Some(verb_word) = parsed.positional.first() else {
            return Ok(rest.to_vec());
        };
        let verb = reg
            .verb(verb_word)
            .or_else(|| {
                reg.alias(verb_word)
                    .and_then(|a| a.expands.first())
                    .and_then(|v| reg.verb(v))
            })
            .ok_or_else(|| format!("unknown verb `{verb_word}` in `{cmd}`"))?;
        if !verb.subcommands.is_empty() {
            let sub = parsed
                .positional
                .get(1)
                .ok_or_else(|| format!("missing subcommand for `{}` in `{cmd}`", verb.name))?;
            if !verb.subcommands.contains(sub) {
                return Err(format!(
                    "unknown subcommand `{sub}` for `{}` in `{cmd}`",
                    verb.name
                ));
            }
        }
        for flag in parsed.flags.keys() {
            if !reg.global.flags.contains(flag) && !verb.flags.contains(flag) {
                return Err(format!(
                    "flag `{flag}` not registered on `{}` in `{cmd}`",
                    verb.name
                ));
            }
        }
        for sw in &parsed.switches {
            if !reg.global.switches.contains(sw) && !verb.switches.contains(sw) {
                return Err(format!(
                    "switch `{sw}` not registered on `{}` in `{cmd}`",
                    verb.name
                ));
            }
        }
        // `fa tb` requires a period selector (`--period`, `--fiscal-year`, or `--as-of`).
        if verb.name == "tb"
            && !parsed.flags.contains_key("--period")
            && !parsed.flags.contains_key("--fiscal-year")
            && !parsed.flags.contains_key("--as-of")
        {
            return Err(format!(
                "`fa tb` in `{cmd}` omits required `--period`, `--fiscal-year`, or `--as-of`"
            ));
        }
        Ok(rest.to_vec())
    };

    // Planted negative tests: prove the gate catches bad flags, bad subcommands, and bare `fa tb`.
    assert!(
        validate_template("fa tb --period <code> --nonexistent-flag 1 --json").is_err(),
        "planted unregistered flag must fail the gate"
    );
    assert!(
        validate_template("fa verify imaginary --json").is_err(),
        "planted unknown subcommand must fail the gate"
    );
    assert!(
        validate_template("fa tb --json").is_err(),
        "planted selector-less `fa tb` must fail the gate"
    );

    // Every `[[next_action]]` in `verbs.toml` must pass structural validation AND execute cleanly
    // (or, for `resolve` on a non-hold intent, reach the kernel rather than failing on CLI usage).
    for event in &reg.events {
        for action in reg.next_actions_for(&event.name) {
            let argv = validate_template(&action.command).unwrap_or_else(|e| {
                panic!(
                    "next_action `{}` on event `{}` failed gate: {e}",
                    action.command, event.name
                )
            });
            let words: Vec<&str> = argv.iter().map(String::as_str).collect();
            let (code, stdout, stderr) = run_cmd(&words);
            if action.command.starts_with("fa resolve ") {
                // `intent.json` is an Original intent without `resolves`, so `fa resolve`
                // reaches the handler's intent validation rather than failing on unknown verb/flag.
                assert!(
                    !stderr.contains("unknown command") && !stderr.contains("unknown flag"),
                    "next_action `{}` failed CLI dispatch: {stderr}",
                    action.command
                );
            } else {
                assert_eq!(
                    code, 0,
                    "next_action `{}` on event `{}` exited with {code}: stdout={stdout} stderr={stderr}",
                    action.command, event.name
                );
            }
        }
    }

    // 3. Check `fa robot-docs guide` names the admissible route of every
    // correction class it mentions. Each was once refused as unimplemented
    // (FA-REF-102); each now posts only through its own route: a Replacement
    // as a pair with its Reversal, a Reclassification through `fa reclass`,
    // and a PriorPeriodAdjustment, Revision or Restatement as an approved
    // restatement case's entry (fa-xvba, fa-75j4, fa-651f). A class named
    // without its route would advertise a post the kernel refuses.
    let (_, guide_out, _) = run_cmd(&["robot-docs", "guide", "--json"]);
    let guide_doc = doc(&guide_out);
    let guide_text = text(&guide_doc, "text");
    for (class, route) in [
        ("Replacement", "--replace-with"),
        ("Reclassification", "fa reclass"),
        ("Revision", "fa case post"),
        ("Restatement", "fa case post"),
        ("PriorPeriodAdjustment", "fa case post"),
    ] {
        if guide_text.contains(class) {
            assert!(
                guide_text.contains(route),
                "robot-docs guide mentions correction class `{class}` without its route `{route}`"
            );
        }
    }
    // Each constrained protocol must disclose its exact boundary as well as
    // its route; mentioning a correction class must not imply unrestricted posting.
    correction_guide_boundaries(guide_text).unwrap();

    // 4. On a launch-bound surface, a kernel refusal whose catalog fix mentions `--grant`
    // (`FA-REF-011`) rewrites its fix so that it never instructs the caller to pass `--grant`.
    let auth = fa_cli::authority::LaunchAuthority::new(
        book_dir.clone(),
        None,
        "agent-1",
        fa_cli::authority::LaunchProfile::Agent,
        &["read"],
    )
    .unwrap();
    let refusal = fa_journal::Refusal::new(
        "FA-REF-011",
        7,
        "missing Post capability",
        "plan §14.2",
        "issue a capability token with --grant <profile> or request elevation",
    );
    let (code, cap) = fa_cli::cli::refuse_with_authority(
        &["fa".into(), "post".into(), "--json".into()],
        refusal,
        &auth,
        true,
    );
    assert_eq!(code, 7);
    let err_fix = field(&cap.stdout, "fix").unwrap_or_default();
    assert!(
        !err_fix.contains("--grant"),
        "bound refusal fix must not suggest `--grant`: {err_fix}"
    );
    Ok(())
}

#[test]
fn verify_periods_reports_refolded_lifecycle_and_rejects_period_filters() -> std::io::Result<()> {
    let dir = tmp("verify-periods-ok")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Verify Periods Co", "--json"]);
    let created = ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    let birth = field(&created, "recorded_at").expect("period birth sequence");
    ok(&["period", "open", "FY2026-P03", "--reason", "1", "--json"]);
    ok(&[
        "period",
        "soft-close",
        "FY2026-P03",
        "--reason",
        "1",
        "--json",
    ]);

    let (code, out, err) = fa(Some(&book), &["verify", "periods", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("periods_verified"));
    let d = doc(&out);
    assert_eq!(int(&d, "periods_checked"), Some(15));
    assert_eq!(int(&d, "legacy_periods"), Some(0));
    assert_eq!(int(&d, "transitions_checked"), Some(2));
    assert_eq!(int(&d, "approvals_checked"), Some(0));
    assert_eq!(int(&d, "unsigned_approvals"), Some(0));
    assert_eq!(int(&d, "unissued_approvals"), Some(0));
    assert_eq!(int(&d, "history_entries_checked"), Some(3));
    assert_eq!(int(&d, "history_commits_checked"), int(&d, "known_at"));
    assert!(arr(&d, "drift").is_empty());
    let p03 = arr(&d, "periods")
        .iter()
        .find(|p| p.get("code").and_then(Json::as_str) == Some("FY2026-P03"))
        .expect("FY2026-P03 check row");
    assert_eq!(text(p03, "born_state"), "Future");
    assert_eq!(text(p03, "stored_state"), "SoftClosed");
    assert_eq!(text(p03, "refolded_state"), "SoftClosed");
    assert_eq!(int(p03, "transitions"), Some(2));
    assert_eq!(p03.get("green"), Some(&Json::Bool(true)));

    // The CLI reopens the real disk book for every command. An earlier
    // prefix must retain its own birth state despite later state versions.
    let earlier = ok(&["verify", "periods", "--as-known-at", birth, "--json"]);
    let historical = doc(&earlier);
    assert_eq!(int(&historical, "known_at"), birth.parse::<i128>().ok());
    assert_eq!(
        int(&historical, "history_commits_checked"),
        int(&historical, "known_at")
    );
    assert_eq!(int(&historical, "history_entries_checked"), Some(1));
    assert_eq!(int(&historical, "transitions_checked"), Some(0));
    let old_p03 = arr(&historical, "periods")
        .iter()
        .find(|p| p.get("code").and_then(Json::as_str) == Some("FY2026-P03"))
        .expect("historical FY2026-P03 check row");
    assert_eq!(text(old_p03, "stored_state"), "Future");
    assert_eq!(text(old_p03, "refolded_state"), "Future");

    // Period filters and extra arguments are rejected with exit 2 (usage).
    for bad in [
        &["verify", "periods", "--period", "FY2026-P03", "--json"][..],
        &["verify", "periods", "--fiscal-year", "2026", "--json"][..],
        &["verify", "periods", "extra", "--json"][..],
        &["verify", "approvals", "--period", "FY2026-P03", "--json"][..],
        &["verify", "approvals", "--fiscal-year", "2026", "--json"][..],
        &["verify", "approvals", "extra", "--json"][..],
    ] {
        let (c, o, e) = fa(None, bad);
        assert_eq!(c, 2, "args={bad:?}: {o}\n{e}");
        assert_eq!(text(&doc(&o), "class"), "usage");
    }
    // A selector on an unsupported verification must not silently verify HEAD.
    // Reject it before opening a book, through the same surface MCP invokes.
    for target in ["projections", "replay"] {
        let (code, out, err) = fa(None, &["verify", target, "--as-known-at", "1", "--json"]);
        assert_eq!(code, 2, "target={target}: {out}\n{err}");
        let error = doc(&out);
        assert_eq!(text(&error, "class"), "usage");
        assert!(
            text(&error, "message").starts_with(&format!(
                "--as-known-at is not a flag of `fa verify {target}`; it belongs to verify "
            )),
            "{out}"
        );
    }
    Ok(())
}

#[test]
fn verify_periods_exits_eight_on_mirror_drift_or_deleted_birth_history() -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa::{Book, BookKeys, Entropy};
    use fa_journal::BookSpec;
    use fa_model::Id128;
    use fa_model::symbols::{property, relation};
    use fa_money::UnitRegistry;
    use fa_time::PeriodState;
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let dir = tmp("verify-periods-drift")?;
    let book = dir.join("book");
    let book_id = Id128([63; 16]);
    let keys = BookKeys::for_development(63);
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let mut handle = Book::create_dir(
        &book,
        keys.clone(),
        BookSpec {
            book_id,
            name: "Verify periods drift".into(),
            base_unit: usd,
            calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(63),
    )
    .unwrap();
    keys.save(&book.join("book.keys")).unwrap();
    let birth_control = fa_journal::period_creation::creation_vid(handle.context(), 2026);
    let (birth, definitions) = handle
        .create_periods(
            2026,
            fgdb_types::VId(1),
            &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    drop(handle);

    let (code, out, err) = fa(
        Some(&book),
        &["period", "open", "FY2026-P03", "--reason", "1", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([63; 32], DatabaseSecurityNamespaceId([64; 32]), [65; 32]),
        ))
        .unwrap();
    let pvid = fa_model::period_vid("fiscal", "FY2026-P03");
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        pvid,
        property::STATE,
        Some(CanonicalScalar::Int(i64::from(PeriodState::Closed.tag()))),
    );
    let damaged_at = runtime.block_on(db.write(&ctx.commit(), batch)).unwrap();
    drop(db);

    let (code, red, err) = fa(Some(&book), &["verify", "periods", "--json"]);
    assert_eq!(code, 8, "{red}\n{err}");
    assert_eq!(field(&red, "event"), Some("error"));
    let error = doc(&red);
    assert_eq!(text(&error, "class"), "verification");
    assert!(text(&error, "cite").contains("FA-INV-02"));
    let detail = error.get("detail").expect("periods verification detail");
    assert_eq!(int(detail, "known_at"), Some(i128::from(damaged_at.0)));
    assert!(
        arr(detail, "drift")
            .iter()
            .filter_map(Json::as_str)
            .any(|d| d.contains("FY2026-P03") && d.contains("Closed") && d.contains("Open")),
        "{red}"
    );

    // Remove the entire fiscal-year projection and its birth control.
    // A live-row-only verifier has no surviving declaration to discover.
    // The native history still proves that the immutable Entry was deleted.
    let mut db = runtime
        .block_on(Database::open(
            &ctx.commit(),
            &book.join("store"),
            DatabaseKeys::new([63; 32], DatabaseSecurityNamespaceId([64; 32]), [65; 32]),
        ))
        .unwrap();
    let mut deletion = WriteBatch::new(relation::IN_BOOK);
    for vid in definitions
        .iter()
        .map(|period| fa_model::period_vid("fiscal", &period.code))
        .chain(std::iter::once(birth_control))
    {
        deletion.delete_edge(fa_journal::rows::edge_id(
            relation::IN_BOOK,
            vid,
            fa_journal::rows::book_root(),
        ));
        deletion.delete_vertex(vid);
    }
    runtime.block_on(db.write(&ctx.commit(), deletion)).unwrap();
    drop(db);

    let (code, deleted, err) = fa(Some(&book), &["verify", "periods", "--json"]);
    assert_eq!(code, 8, "{deleted}\n{err}");
    assert!(
        !deleted.contains("\"event\":\"periods_verified\""),
        "{deleted}"
    );
    let error = doc(&deleted);
    assert_eq!(text(&error, "class"), "verification");
    assert!(text(&error, "cite").contains("FA-INV-02"));
    let detail = error.get("detail").expect("native history finding");
    assert!(text(detail, "problem").contains("Entry"), "{deleted}");

    let selected = birth.0.to_string();
    let (code, historical, err) = fa(
        Some(&book),
        &["verify", "periods", "--as-known-at", &selected, "--json"],
    );
    assert_eq!(code, 0, "{historical}\n{err}");
    let historical = doc(&historical);
    assert_eq!(int(&historical, "known_at"), Some(i128::from(birth.0)));
    assert_eq!(int(&historical, "periods_checked"), Some(15));
    assert_eq!(int(&historical, "history_entries_checked"), Some(1));
    assert!(arr(&historical, "drift").is_empty());
    Ok(())
}

#[test]
fn off_balance_commitment_and_statistical_headcount_cli_scenario() -> std::io::Result<()> {
    let dir = tmp("off-balance-statistical-cli")?;
    let book = dir.join("book");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Sales Revenue","type":"Revenue","unit":"USD"},
            {"code":"8510","name":"LOC Commitment","type":"OffBalance","unit":"USD"},
            {"code":"8520","name":"LOC Counter","type":"OffBalance","unit":"USD"},
            {"code":"9100","name":"Engineering Headcount","type":"Statistical","unit":"EACH"}
        ]}"#,
    );
    let (c, o, e) = fa(
        Some(&book),
        &["book", "create", "--name", "OffBalStat Co", "--json"],
    );
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(c, 0, "{o}\n{e}");

    let ev_oid = source_doc(&dir, &book);

    // 1. Cross-class Asset + OffBalance fails with exit 3 (FA-REF-001)
    let bad_cross = write(
        &dir,
        "bad_cross.json",
        r#"{"idempotency_key":"bad-cross","effective_date":"2026-03-15","description":"cross","legs":[
            {"side":"debit","account":"1000","amount":"500.00 USD"},
            {"side":"credit","account":"8520","amount":"500.00 USD"}
        ]}"#,
    );
    let (c, o, e) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &bad_cross,
            "--evidence",
            &ev_oid,
            "--json",
        ],
    );
    assert_eq!(c, 3, "{o}\n{e}");
    assert!(o.contains("FA-REF-001"), "{o}");

    // 2. Post monetary revenue (1000.00 USD), OffBalance commitment (2500.00 USD),
    //    and single-sided Statistical headcount (17 EACH)
    let sale_intent = write(
        &dir,
        "sale.json",
        r#"{"idempotency_key":"sale-1","effective_date":"2026-03-15","description":"sale","legs":[
            {"side":"debit","account":"1000","amount":"1000.00 USD"},
            {"side":"credit","account":"4000","amount":"1000.00 USD"}
        ]}"#,
    );
    let offbal_intent = write(
        &dir,
        "offbal.json",
        r#"{"idempotency_key":"loc-1","effective_date":"2026-03-15","description":"LOC commitment","legs":[
            {"side":"debit","account":"8510","amount":"2500.00 USD"},
            {"side":"credit","account":"8520","amount":"2500.00 USD"}
        ]}"#,
    );
    let stat_intent = write(
        &dir,
        "stat.json",
        r#"{"idempotency_key":"hc-1","effective_date":"2026-03-15","description":"headcount","legs":[
            {"side":"debit","account":"9100","amount":"17 EACH"}
        ]}"#,
    );
    for intent in [&sale_intent, &offbal_intent, &stat_intent] {
        let (c, o, e) = fa(
            Some(&book),
            &["post", "--intent", intent, "--evidence", &ev_oid, "--json"],
        );
        assert_eq!(c, 0, "{o}\n{e}");
    }

    // 3. Trial balance shows all rows, but monetary footing (`totals`) includes only 1000.00 USD
    let (c, tb_out, e) = fa(Some(&book), &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(c, 0, "{tb_out}\n{e}");
    let tb_doc = doc(&tb_out);
    let tb_data = tb_doc.get("data").unwrap_or(&tb_doc);
    assert_eq!(tb_data.get("balanced"), Some(&Json::Bool(true)));
    let totals = arr(tb_data, "unit_totals");
    assert_eq!(totals.len(), 1, "{tb_out}");
    assert_eq!(text(&totals[0], "unit"), "USD");
    assert_eq!(text(&totals[0], "debits"), "1000.00 USD");
    assert_eq!(text(&totals[0], "credits"), "1000.00 USD");
    let rows = arr(tb_data, "rows");
    assert!(
        rows.iter()
            .any(|r| text(r, "code") == "8510" && text(r, "debits") == "2500.00 USD"),
        "{tb_out}"
    );
    assert!(
        rows.iter()
            .any(|r| text(r, "code") == "9100" && text(r, "debits") == "17 EACH"),
        "{tb_out}"
    );

    // 4. Financial statements exclude OffBalance and Statistical accounts from footing
    let (c, bs_out, e) = fa(
        Some(&book),
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--json",
        ],
    );
    assert_eq!(c, 0, "{bs_out}\n{e}");
    let bs_doc = doc(&bs_out);
    let bs_data = bs_doc.get("data").unwrap_or(&bs_doc);
    let bs_lines = arr(bs_data, "lines");
    let usd_assets = bs_lines
        .iter()
        .find(|l| text(l, "code") == "assets" && text(l, "unit") == "USD")
        .expect("usd assets line");
    assert_eq!(
        arr(usd_assets, "amounts"),
        &[Json::Str("1000.00 USD".into())]
    );
    let usd_check = bs_lines
        .iter()
        .find(|l| text(l, "code") == "balance_check" && text(l, "unit") == "USD")
        .expect("usd balance_check line");
    assert_eq!(arr(usd_check, "amounts"), &[Json::Str("0.00 USD".into())]);
    Ok(())
}

/// tru 0.1.1 serializes integral JSON numbers as `6.0`. Normalize only that
/// exact representation outside strings, without floating-point arithmetic.
/// Fractions, exponents, malformed JSON and out-of-range integers still go
/// through the production parser unchanged and are refused. A decoder that
/// changes an integer's value still fails the differential equality below.
fn parse_tru_integer_json(text: &str) -> Result<Json, json::ParseError> {
    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let (mut quoted, mut escaped) = (false, false);
    while let Some(ch) = chars.next() {
        if quoted {
            normalized.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = false;
            }
        } else if ch == '"' {
            quoted = true;
            normalized.push(ch);
        } else if ch == '-' || ch.is_ascii_digit() {
            let mut number = String::from(ch);
            while let Some(&next) = chars.peek()
                && (next.is_ascii_digit() || matches!(next, '.' | 'e' | 'E' | '+' | '-'))
            {
                number.push(next);
                let _ = chars.next();
            }
            normalized.push_str(number.strip_suffix(".0").unwrap_or(&number));
        } else {
            normalized.push(ch);
        }
    }
    json::parse(&normalized)
}

#[test]
fn tru_integer_adapter_preserves_text_and_rejects_fractional_or_changed_values() {
    let expected =
        json::parse(r#"{"n":6,"negative":-7,"text":"6.0, \\\"8.0\\\"","zero":0}"#).unwrap();
    assert_eq!(
        parse_tru_integer_json(r#"{"n":6.0,"negative":-7.0,"text":"6.0, \\\"8.0\\\"","zero":0.0}"#)
            .unwrap(),
        expected
    );
    for refused in [
        "6.5",
        "1e2",
        "1.0e0",
        "01.0",
        "6.5.0",
        "170141183460469231731687303715884105728.0",
    ] {
        assert!(parse_tru_integer_json(refused).is_err(), "{refused}");
    }
    // The input parser's accounting contract is unchanged.
    assert!(json::parse("6.0").is_err());
    assert_ne!(parse_tru_integer_json("6.0").unwrap(), Json::Int(7));
    // In particular, an external binary64 rounding loss is never repaired
    // by guessing the original integer.
    assert_ne!(
        parse_tru_integer_json("9007199254740992.0").unwrap(),
        Json::Int(9_007_199_254_740_993)
    );
}

#[test]
fn toon_robot_output_format_and_differential_oracle() -> std::io::Result<()> {
    let dir = tmp("toon-format-cli")?;
    let book = dir.join("book");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Sales Revenue","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    let (c, o, e) = fa(
        Some(&book),
        &["book", "create", "--name", "Toon Co", "--json"],
    );
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(
        Some(&book),
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    assert_eq!(c, 0, "{o}\n{e}");
    let (c, o, e) = fa(Some(&book), &["period", "open", "FY2026-P03", "--json"]);
    assert_eq!(c, 0, "{o}\n{e}");

    let ev_oid = source_doc(&dir, &book);
    let sale_intent = write(
        &dir,
        "sale.json",
        r#"{"idempotency_key":"toon-sale-1","effective_date":"2026-03-10","description":"Consulting invoice & payment","legs":[
            {"side":"debit","account":"1000","amount":"1500.00 USD"},
            {"side":"credit","account":"4000","amount":"1500.00 USD"}
        ]}"#,
    );
    let (c, out, err) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &sale_intent,
            "--evidence",
            &ev_oid,
            "--format",
            "toon",
        ],
    );
    assert_eq!(c, 0, "{out}\n{err}");
    assert!(out.contains("event: posted\n"), "{out}");
    assert!(out.contains("v: 1\n"), "{out}");

    // Read verbs under `--format toon`: tb, chart list, period list, open-items,
    // explain balance, statement balance-sheet, robot-docs guide.
    let commands: &[(&str, &[&str])] = &[
        ("tb", &["tb", "--period", "FY2026-P03", "--format", "toon"]),
        ("chart_list", &["chart", "list", "--format=toon"]),
        ("period_list", &["period", "list", "--format", "toon"]),
        (
            "open_items",
            &["open-items", "--account", "1000", "--format", "toon"],
        ),
        (
            "explain_balance",
            &[
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--format",
                "toon",
            ],
        ),
        (
            "statement_bs",
            &[
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--format",
                "toon",
            ],
        ),
        (
            "robot_docs_guide",
            &["robot-docs", "guide", "--format", "toon"],
        ),
    ];

    let tru_available = std::process::Command::new("tru")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    for (label, args) in commands {
        let (c_toon, out_toon, err_toon) = fa(Some(&book), args);
        assert_eq!(c_toon, 0, "{label} toon failed: {out_toon}\n{err_toon}");
        assert!(
            out_toon.contains("v: 1\n"),
            "{label} should contain v: 1 header: {out_toon}"
        );
        assert!(
            out_toon.contains("\nevent: "),
            "{label} should contain event field: {out_toon}"
        );

        // Equivalent `--json` invocation for comparison
        let mut json_args: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| *a != "--format" && *a != "toon" && *a != "--format=toon")
            .collect();
        json_args.push("--json");
        let (c_json, out_json, err_json) = fa(Some(&book), &json_args);
        assert_eq!(c_json, 0, "{label} json failed: {out_json}\n{err_json}");

        // Verify that parsing the JSON output and calling render_toon() produces the exact CLI output
        let parsed_json = json::parse(out_json.trim()).expect("parse --json envelope");
        assert_eq!(
            out_toon.trim_end_matches('\n'),
            parsed_json.render_toon(),
            "{label} CLI --format toon output must equal Json::render_toon() of --json"
        );

        // If `tru` reference decoder is installed in PATH, run differential round-trip check
        if tru_available {
            let mut child = std::process::Command::new("tru")
                .arg("--decode")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            {
                use std::io::Write;
                let stdin = child.stdin.as_mut().expect("tru stdin");
                stdin.write_all(out_toon.as_bytes())?;
            }
            let decoded = child.wait_with_output()?;
            assert!(
                decoded.status.success(),
                "tru --decode failed on {label}: {}",
                String::from_utf8_lossy(&decoded.stderr)
            );
            let decoded_str = String::from_utf8(decoded.stdout)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let roundtripped = parse_tru_integer_json(decoded_str.trim()).unwrap_or_else(|error| {
                panic!("{label}: parse tru --decode output: {error:?}\n{decoded_str}")
            });
            assert_eq!(
                roundtripped, parsed_json,
                "tru --decode round-trip mismatch on {label}"
            );
        }
    }

    if !tru_available {
        eprintln!(
            "NOTE: external `tru` binary not in PATH; differential decode check UNRUN (in-house TOON v3.0 golden spec fixtures verified in fa-verbs)."
        );
    }

    // Verify tabular array formatting in `tb --format toon` and that numeric account codes remain quoted strings
    let (_, tb_toon, _) = fa(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--format", "toon"],
    );
    assert!(
        tb_toon
            .contains("rows[2]{code,credits,credits_pending,debits,debits_pending,name,net,type}:"),
        "tb rows should use TOON tabular header: {tb_toon}"
    );
    assert!(
        tb_toon.contains("\"1000\",0.00 USD,0.00 USD,1500.00 USD,0.00 USD,Cash,1500.00 USD,Asset"),
        "account code '1000' must be quoted so it stays a string, while '1500.00 USD' is an unquoted string token: {tb_toon}"
    );
    assert!(
        tb_toon.contains(
            "\"4000\",1500.00 USD,0.00 USD,0.00 USD,0.00 USD,Sales Revenue,\"-1500.00 USD\",Revenue"
        ),
        "negative amount '-1500.00 USD' must be quoted in TOON v3.0: {tb_toon}"
    );

    // Verify `--format json` is an exact alias for `--json`
    let (c_fmt_json, out_fmt_json, _) = fa(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--format", "json"],
    );
    let (c_flag_json, out_flag_json, _) =
        fa(Some(&book), &["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(c_fmt_json, 0);
    assert_eq!(c_flag_json, 0);
    assert_eq!(out_fmt_json, out_flag_json);

    // Verify `--format text` forces human table mode
    let (c_text, out_text, _) = fa(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--format", "text"],
    );
    assert_eq!(c_text, 0);
    assert!(
        !out_text.starts_with('{') && !out_text.contains("\nv: 1\n"),
        "text mode must emit human table: {out_text}"
    );

    // Verify error envelope under `--format toon` renders in TOON format
    let (c_err_toon, out_err_toon, _) = fa(
        Some(&book),
        &["tb", "--period", "UNKNOWN", "--format", "toon"],
    );
    assert_eq!(c_err_toon, 7, "{out_err_toon}");
    assert!(out_err_toon.contains("event: error\n"), "{out_err_toon}");
    assert!(out_err_toon.contains("  exit: 7\n"), "{out_err_toon}");

    // Verify conflicting `--json` and `--format toon` refuses with exit code 2
    let (c_conflict, out_conflict, _) = fa(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--json", "--format", "toon"],
    );
    assert_eq!(c_conflict, 2, "{out_conflict}");
    assert!(
        out_conflict.contains("--json and --format disagree"),
        "{out_conflict}"
    );

    // Verify unknown `--format yaml` refuses with exit code 2
    let (c_bad, out_bad, err_bad) = fa(
        Some(&book),
        &["tb", "--period", "FY2026-P03", "--format", "yaml"],
    );
    assert_eq!(c_bad, 2, "{out_bad}\n{err_bad}");
    assert!(
        err_bad.contains("unknown output format `yaml`"),
        "{out_bad}\n{err_bad}"
    );

    Ok(())
}

/// fa-1d6: `fa capabilities --as <principal> [--grant <op>]... --json` exposes
/// `data.capability.binding.commitment` (64-hex); `fa capability revoke`
/// requires `--yes` (FA-REF-007, exit 7) and `issue_capability` (FA-REF-011,
/// exit 7); a confirmed revocation journals a `PolicyControl` entry and is
/// idempotent on repeat; subsequent `post` and `period` transitions under the
/// revoked capability refuse with `FA-REF-023` (exit 7) naming `fa capabilities`.
#[test]
fn capability_revocation_journals_policy_control_and_refuses_revoked_tokens_idempotently()
-> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("capability-revoke")?;
    let fa_b = |args: &[&str]| fa(Some(&book), args);

    // 1. Discover capability commitments via `fa capabilities --json`.
    let (code, caps_post_out, _) =
        fa_b(&["capabilities", "--as", "clerk", "--grant", "post", "--json"]);
    assert_eq!(code, 0, "{caps_post_out}");
    let clerk_post_commitment = text(
        &doc(&caps_post_out)
            .get("capability")
            .and_then(|c| c.get("binding"))
            .cloned()
            .unwrap_or(Json::Null),
        "commitment",
    )
    .to_string();
    assert_eq!(clerk_post_commitment.len(), 64, "{caps_post_out}");

    // A revocation covers one capability, and a close acts under two ops: it
    // names the scheduled reversals it leaves out, which are book content.
    let (code, caps_close_out, _) = fa_b(&[
        "capabilities",
        "--as",
        "clerk",
        "--grant",
        "close",
        "--grant",
        "read",
        "--json",
    ]);
    assert_eq!(code, 0, "{caps_close_out}");
    let clerk_soft_close_commitment = text(
        &doc(&caps_close_out)
            .get("capability")
            .and_then(|c| c.get("binding"))
            .cloned()
            .unwrap_or(Json::Null),
        "commitment",
    )
    .to_string();
    assert_eq!(clerk_soft_close_commitment.len(), 64, "{caps_close_out}");
    assert_ne!(clerk_post_commitment, clerk_soft_close_commitment);

    // 2. Unconfirmed `fa capability revoke` refuses FA-REF-007 (exit 7).
    let (code, unconfirmed_out, _) = fa_b(&[
        "capability",
        "revoke",
        "--commitment",
        &clerk_post_commitment,
        "--as",
        "controller",
        "--grant",
        "issue_capability",
        "--json",
    ]);
    assert_eq!(code, 7, "{unconfirmed_out}");
    assert_eq!(text(&doc(&unconfirmed_out), "refusal_id"), "FA-REF-007");
    assert!(
        text(&doc(&unconfirmed_out), "fix").contains("fa capabilities --json"),
        "{unconfirmed_out}"
    );

    // Revoker without `issue_capability` refuses FA-REF-011 (exit 7).
    let (code, no_grant_out, _) = fa_b(&[
        "capability",
        "revoke",
        "--commitment",
        &clerk_post_commitment,
        "--as",
        "controller",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 7, "{no_grant_out}");
    assert_eq!(text(&doc(&no_grant_out), "refusal_id"), "FA-REF-011");

    // 3. Confirmed `fa capability revoke` journals PolicyControl and is idempotent.
    let (code, revoked_out, _) = fa_b(&[
        "capability",
        "revoke",
        "--commitment",
        &clerk_post_commitment,
        "--as",
        "controller",
        "--grant",
        "issue_capability",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 0, "{revoked_out}");
    assert_eq!(field(&revoked_out, "event"), Some("capability_revoked"));
    let first_data = doc(&revoked_out);
    assert_eq!(
        first_data.get("already_recorded"),
        Some(&Json::Bool(false)),
        "{revoked_out}"
    );
    let first_entry = text(&first_data, "control_entry").to_string();
    let first_seq = int(&first_data, "recorded_at").unwrap();

    let (code, repeat_out, _) = fa_b(&[
        "capability",
        "revoke",
        "--commitment",
        &clerk_post_commitment,
        "--as",
        "controller",
        "--grant",
        "issue_capability",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 0, "{repeat_out}");
    let repeat_data = doc(&repeat_out);
    assert_eq!(
        repeat_data.get("already_recorded"),
        Some(&Json::Bool(true)),
        "{repeat_out}"
    );
    assert_eq!(text(&repeat_data, "control_entry"), first_entry);
    assert_eq!(int(&repeat_data, "recorded_at"), Some(first_seq));

    // Also revoke clerk's soft_close capability.
    let (code, revoked_close_out, _) = fa_b(&[
        "capability",
        "revoke",
        "--commitment",
        &clerk_soft_close_commitment,
        "--as",
        "controller",
        "--grant",
        "issue_capability",
        "--yes",
        "--json",
    ]);
    assert_eq!(code, 0, "{revoked_close_out}");

    // 4. Subsequent `post` and `period` transition under the revoked capabilities
    // refuse with FA-REF-023 (exit 7) and name `fa capabilities` in `fix`.
    let entry = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-10","description":"March rent","idempotency_key":"rent-revoked","legs":[{"side":"debit","account":"6000","amount":"50.00 USD"},{"side":"credit","account":"1000","amount":"50.00 USD"}]}"#,
    );
    let (code, post_refused, _) = fa_b(&[
        "post",
        "--intent",
        &entry,
        "--evidence",
        &ev,
        "--as",
        "clerk",
        "--json",
    ]);
    assert_eq!(code, 7, "{post_refused}");
    let post_err = doc(&post_refused);
    assert_eq!(
        text(&post_err, "refusal_id"),
        "FA-REF-023",
        "{post_refused}"
    );
    assert!(
        text(&post_err, "fix").contains("fa capability issue"),
        "{post_refused}"
    );

    let (code, period_refused, _) = fa_b(&[
        "period",
        "soft-close",
        "FY2026-P03",
        "--as",
        "clerk",
        "--json",
    ]);
    assert_eq!(code, 7, "{period_refused}");
    let period_err = doc(&period_refused);
    assert_eq!(
        text(&period_err, "refusal_id"),
        "FA-REF-023",
        "{period_refused}"
    );
    assert!(
        text(&period_err, "fix").contains("fa capability issue"),
        "{period_refused}"
    );

    // Another principal's unrevoked capability still succeeds.
    let (code, posted_out, _) = fa_b(&[
        "post",
        "--intent",
        &entry,
        "--evidence",
        &ev,
        "--as",
        "senior-clerk",
        "--json",
    ]);
    assert_eq!(code, 0, "{posted_out}");
    assert_eq!(field(&posted_out, "event"), Some("posted"));

    Ok(())
}

/// fa-2ly: `fa lots` (`fa gl lots`) lists cost-basis lots on an `AnyUnit`
/// account, plans disposals under `FIFO`, `LIFO`, `WeightedAverage`, and
/// `SpecificId`, refuses `LIFO` under `IFRS` citing `IAS 2.25`, and refuses
/// over-relief with `FA-REF-072` naming `open_quantity`.
#[test]
fn lots_cli_fifo_lifo_wac_specific_id_ifrs_refusal_and_over_relief() -> std::io::Result<()> {
    let dir = tmp("lots-cli")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Lots Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1400","name":"Crypto Inventory","type":"Asset","unit":"any"},
            {"code":"3999","name":"Position Clearing","type":"Equity","unit":"any"}
        ]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);

    // Acquire Lot 1: 2.00000000 BTC @ $100.00 USD
    let buy1 = write(
        &dir,
        "buy1.json",
        r#"{
            "effective_date":"2026-03-05",
            "idempotency_key":"buy-lot-1",
            "legs":[
                {"side":"debit","account":"1400","amount":"2.00000000 BTC"},
                {"side":"credit","account":"3999","amount":"2.00000000 BTC"},
                {"side":"debit","account":"1400","amount":"100.00 USD"},
                {"side":"credit","account":"1000","amount":"100.00 USD"}
            ]
        }"#,
    );
    let p1 = doc(&ok(&[
        "post",
        "--intent",
        &buy1,
        "--evidence",
        &ev,
        "--json",
    ]));
    let lot1_vid = text(&p1, "vid").to_string();

    // Acquire Lot 2: 3.00000000 BTC @ $240.00 USD
    let buy2 = write(
        &dir,
        "buy2.json",
        r#"{
            "effective_date":"2026-03-10",
            "idempotency_key":"buy-lot-2",
            "legs":[
                {"side":"debit","account":"1400","amount":"3.00000000 BTC"},
                {"side":"credit","account":"3999","amount":"3.00000000 BTC"},
                {"side":"debit","account":"1400","amount":"240.00 USD"},
                {"side":"credit","account":"1000","amount":"240.00 USD"}
            ]
        }"#,
    );
    let p2 = doc(&ok(&[
        "post",
        "--intent",
        &buy2,
        "--evidence",
        &ev,
        "--json",
    ]));
    let lot2_vid = text(&p2, "vid").to_string();

    // Plan FIFO disposal of 3.00000000 BTC -> takes all 2 BTC of Lot 1 ($100) + 1 BTC of Lot 2 ($80) = $180.00 USD
    let fifo = doc(&ok(&[
        "lots",
        "--account",
        "1400",
        "--relieve",
        "3.00000000 BTC",
        "--law",
        "FIFO",
        "--json",
    ]));
    assert_eq!(int(&fifo, "count"), Some(2));
    let fifo_plan = fifo.get("disposal_plan").expect("disposal_plan");
    assert_eq!(text(fifo_plan, "law"), "FIFO");
    assert_eq!(text(fifo_plan, "total_cost"), "180.00 USD");

    // Plan LIFO disposal of 3.00000000 BTC under US-GAAP -> takes all 3 BTC of Lot 2 ($240.00 USD)
    let lifo = doc(&ok(&[
        "gl",
        "lots",
        "--account",
        "1400",
        "--relieve",
        "3.00000000 BTC",
        "--law",
        "LIFO",
        "--regime",
        "US-GAAP",
        "--json",
    ]));
    let lifo_plan = lifo.get("disposal_plan").expect("disposal_plan");
    assert_eq!(text(lifo_plan, "total_cost"), "240.00 USD");

    // Plan SpecificId disposal of 1.50000000 BTC from Lot 2 ($120.00 USD) + 0.50000000 BTC from Lot 1 ($25.00 USD) = $145.00 USD
    let spec = doc(&ok(&[
        "lots",
        "--account",
        "1400",
        "--relieve",
        "2.00000000 BTC",
        "--law",
        "SpecificId",
        "--target",
        &format!("{lot2_vid}:0"),
        "--target",
        &format!("{lot1_vid}:0"),
        "--json",
    ]));
    let spec_plan = spec.get("disposal_plan").expect("disposal_plan");
    assert_eq!(text(spec_plan, "law"), "SpecificId");

    // LIFO under IFRS is refused citing IAS 2.25
    let (ifrs_code, ifrs_out, _) = fa(
        Some(&book),
        &[
            "lots",
            "--account",
            "1400",
            "--relieve",
            "1.00000000 BTC",
            "--law",
            "LIFO",
            "--regime",
            "IFRS",
            "--json",
        ],
    );
    assert_eq!(ifrs_code, 3, "{ifrs_out}");
    let ifrs_err = doc(&ifrs_out);
    assert!(
        text(&ifrs_err, "cite").contains("IAS 2.25")
            || text(&ifrs_err, "message").contains("IAS 2.25"),
        "{ifrs_out}"
    );

    // Over-relief (requesting 6.00000000 BTC when 5.00000000 BTC is open) refuses with FA-REF-072
    let (over_code, over_out, _) = fa(
        Some(&book),
        &[
            "lots",
            "--account",
            "1400",
            "--relieve",
            "6.00000000 BTC",
            "--law",
            "FIFO",
            "--json",
        ],
    );
    assert_eq!(over_code, 3, "{over_out}");
    let over_err = doc(&over_out);
    assert_eq!(text(&over_err, "refusal_id"), "FA-REF-072", "{over_out}");
    assert!(
        text(&over_err, "message").contains("5.00000000 BTC"),
        "{over_out}"
    );

    Ok(())
}

/// fa-oz3: `fa explain lineage <vid>` reports the complete `SUPERSEDES`
/// lineage component containing `<vid>`, each edge's registered `netting_law`
/// from `supersession_kinds.toml`, and the net economic effect per
/// `(account, unit)`.
#[test]
fn explain_lineage_cli_reports_supersession_component_and_net_effect() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("explain-lineage")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    let entry = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-10","description":"March rent","idempotency_key":"lin-rent","legs":[{"side":"debit","account":"6000","amount":"150.00 USD"},{"side":"credit","account":"1000","amount":"150.00 USD"}]}"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &entry,
        "--evidence",
        &ev,
        "--json",
    ]));
    let orig_vid = text(&posted, "vid").to_string();

    // Before reversal, net effect is +150.00 USD on 6000 and -150.00 USD on 1000.
    let before = doc(&ok(&["explain", "lineage", &orig_vid, "--json"]));
    assert_eq!(text(&before, "query_entry"), orig_vid);
    assert_eq!(text(&before, "root_entry"), orig_vid);
    assert_eq!(before.get("fully_reversed"), Some(&Json::Bool(false)));
    assert_eq!(arr(&before, "steps").len(), 1);

    // Reverse the entry.
    let rev = doc(&ok(&[
        "reverse",
        &orig_vid,
        "--reason",
        "WrongAmount",
        "--json",
    ]));
    let rev_vid = text(&rev, "vid").to_string();

    // After reversal, querying either orig_vid or rev_vid returns the 2-step component
    // with `netting_law: "negation"` and 0.00 USD net effect on both accounts.
    let after = doc(&ok(&["explain", "lineage", &rev_vid, "--json"]));
    assert_eq!(text(&after, "query_entry"), rev_vid);
    assert_eq!(text(&after, "root_entry"), orig_vid);
    assert_eq!(after.get("fully_reversed"), Some(&Json::Bool(true)));
    let steps = arr(&after, "steps");
    assert_eq!(steps.len(), 2);
    let sups = arr(&steps[1], "supersedes");
    assert_eq!(sups.len(), 1);
    assert_eq!(text(&sups[0], "kind"), "Reverses");
    assert_eq!(text(&sups[0], "netting_law"), "negation");
    assert_eq!(text(&sups[0], "reason"), "WrongAmount");
    for cell in arr(&after, "net_effect") {
        assert_eq!(text(cell, "net"), "0.00 USD");
    }
    // Neither the original nor its reversal reverses a reversal.
    for step in steps {
        assert_eq!(step.get("reverses_reversal"), Some(&Json::Bool(false)));
    }

    // Reversing the reversal revives the original by parity, and the
    // lineage flags it (plan §8.2; fa-s3wz).
    let revived = doc(&ok(&[
        "reverse",
        &rev_vid,
        "--reason",
        "WrongAmount",
        "--json",
    ]));
    let revived_vid = text(&revived, "vid").to_string();
    let again = doc(&ok(&["explain", "lineage", &revived_vid, "--json"]));
    assert_eq!(text(&again, "root_entry"), orig_vid);
    assert_eq!(again.get("fully_reversed"), Some(&Json::Bool(false)));
    let steps = arr(&again, "steps");
    assert_eq!(steps.len(), 3);
    let flags: Vec<_> = steps
        .iter()
        .map(|step| {
            (
                text(step, "entry").to_string(),
                step.get("reverses_reversal"),
            )
        })
        .collect();
    assert_eq!(
        flags,
        [
            (orig_vid.clone(), Some(&Json::Bool(false))),
            (rev_vid, Some(&Json::Bool(false))),
            (revived_vid, Some(&Json::Bool(true))),
        ]
    );
    assert!(
        arr(&again, "net_effect")
            .iter()
            .all(|cell| text(cell, "net") != "0.00 USD"),
        "the original's effect is back"
    );

    Ok(())
}

/// Plan §4.1, §4.5: parties, instruments and relationships are journaled
/// REA controls a real book can now create from the CLI, so an event can
/// name its participants and resources. Names are sealed and read back as
/// untrusted text; ownership is an exact ratio, never a float; codes are
/// identities, so an exact retry records nothing new.
#[test]
fn parties_instruments_and_relationships_are_recorded_from_the_cli() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("rea-parties")?;
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, _) = fa(Some(&book), args);
        (code, out)
    };
    let vendor = write(
        &dir,
        "vendor.json",
        r#"{"code":"V-17","kind":"Vendor","name":"Acme Supplies","identifiers":{"ein":"12-3456789"},"external_ids":[{"system":"qbo","id":"55"}]}"#,
    );
    let (code, out) = run(&["party", "add", &vendor, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("rea_recorded"));
    assert_eq!(field(&out, "object"), Some("party"));
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    let vendor_vid = field(&out, "target").unwrap().to_string();
    let (code, out) = run(&["party", "add", &vendor, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"));
    assert_eq!(field(&out, "target"), Some(vendor_vid.as_str()));
    for (name, body) in [
        (
            "bank",
            r#"{"code":"BANK-1","kind":"Bank","name":"First Bank"}"#,
        ),
        (
            "owner",
            r#"{"code":"O-1","kind":"BeneficialOwner","name":"J. Doe"}"#,
        ),
    ] {
        let path = write(&dir, &format!("{name}.json"), body);
        let (code, out) = run(&["party", "add", &path, "--json"]);
        assert_eq!(code, 0, "{out}");
    }
    // Usage errors publish nothing: an unregistered kind, an unknown field.
    for body in [
        r#"{"code":"X-1","kind":"Friend","name":"X"}"#,
        r#"{"code":"X-2","kind":"Vendor","name":"X","nickname":"x"}"#,
    ] {
        let path = write(&dir, "bad-party.json", body);
        let (code, out) = run(&["party", "add", &path, "--json"]);
        assert_eq!(code, 2, "{out}");
    }

    // Ownership is an exact ratio under a registered basis.
    let relate = |extra: &[&str]| {
        let mut args = vec![
            "party",
            "relate",
            "O-1",
            "V-17",
            "--kind",
            "owns",
            "--basis",
            "beneficial_ownership",
            "--valid-from",
            "2026-01-01",
            "--json",
        ];
        args.extend_from_slice(extra);
        run(&args)
    };
    for bad in [vec![], vec!["--pct", "0.75"], vec!["--pct", "3/0"]] {
        let (code, out) = relate(&bad);
        assert_eq!(code, 2, "{bad:?}: {out}");
    }
    let (code, out) = relate(&["--pct", "3/4"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "object"), Some("relationship"));

    // An instrument is held at a party and mirrors a GL leaf.
    let account = write(
        &dir,
        "account.json",
        r#"{"code":"BA-1","name":"Operating account","kind":"BankAccount","unit":"USD","held_at":"BANK-1","mirrors":"1000"}"#,
    );
    let (code, out) = run(&["instrument", "add", &account, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "object"), Some("instrument"));
    let instrument_vid = field(&out, "target").unwrap().to_string();
    let (code, out) = run(&["instrument", "add", &account, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"));
    assert_eq!(field(&out, "target"), Some(instrument_vid.as_str()));
    let unmirrored = write(
        &dir,
        "unmirrored.json",
        r#"{"code":"BA-2","name":"Nowhere","kind":"BankAccount","unit":"USD","held_at":"BANK-1","mirrors":"9999"}"#,
    );
    // The write kernel checks the mirrored account under its own write
    // authority (9c201c91 removed the CLI's unscoped chart pre-read), so an
    // unknown account is the registered FA-REF-004 refusal, not a usage error.
    let (code, out) = run(&["instrument", "add", &unmirrored, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-004", "{out}");

    let (code, out) = run(&["party", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let parties = arr(&listed, "parties");
    assert_eq!(parties.len(), 3, "{out}");
    assert_eq!(int(&listed, "relationships"), Some(1));
    let acme = parties
        .iter()
        .find(|p| text(p, "code") == "V-17")
        .expect("vendor listed");
    assert_eq!(text(acme, "kind"), "Vendor");
    assert_eq!(text(acme, "vid"), vendor_vid);
    let name = acme.get("name").expect("opened name");
    assert_eq!(text(name, "untrusted_content"), "Acme Supplies");
    let (code, out) = run(&["instrument", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(arr(&doc(&out), "instruments").len(), 1, "{out}");

    // The event names both: the participant and the instrument resource.
    let (code, out) = run(&[
        "event",
        "record",
        "--code",
        "EV-PAY-1",
        "--kind",
        "payment",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--participant",
        "V-17",
        "--resource",
        "cash_outflow:40.00 USD:BA-1",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("event_recorded"), "{out}");
    Ok(())
}

/// Plan §4.1, §4.5: a legal entity declared at book creation is lifted to
/// its full specification (jurisdiction, functional unit, life span) and new
/// ones are recorded; another system's identifier binds to exactly one
/// party, legal entity or instrument. Each is a journaled control; an exact
/// retry records nothing new.
#[test]
fn legal_entities_and_external_id_bindings_are_recorded_from_the_cli() -> std::io::Result<()> {
    let dir = tmp("entity")?;
    let book = dir.join("book");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "book",
            "create",
            "--name",
            "Group Co",
            "--entity",
            "ACME:Acme Holdings",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let run = |args: &[&str]| {
        let mut full: Vec<&str> = args.to_vec();
        full.push("--json");
        fa(Some(&book), &full)
    };
    // Planted negative: a genesis entity keeps its declared name. Before the
    // lift, so the refusal is the name law's, not "already exists".
    let renamed = write(
        &dir,
        "renamed.json",
        r#"{"code":"ACME","name":"Acme Renamed","jurisdiction":"US-DE","functional_unit":"USD"}"#,
    );
    let (code, out, _) = run(&["entity", "add", &renamed, "--key", "entity:ACME:2"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("was declared at genesis with name"),
        "the genesis name law refuses it: {out}"
    );
    let lifted = write(
        &dir,
        "acme.json",
        r#"{"code":"ACME","name":"Acme Holdings","jurisdiction":"US-DE","functional_unit":"USD","formed":"2015-06-01"}"#,
    );
    let (code, out, err) = run(&["entity", "add", &lifted]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("rea_recorded"), "{out}");
    assert_eq!(field(&out, "object"), Some("legal_entity"));
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    let acme = field(&out, "target").unwrap_or_default().to_string();
    let (code, again, _) = run(&["entity", "add", &lifted]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(field(&again, "already_recorded"), Some("true"), "{again}");
    assert_eq!(field(&again, "target"), Some(acme.as_str()));

    // Planted negative: a dissolution is strictly after formation.
    let backwards = write(
        &dir,
        "backwards.json",
        r#"{"code":"ACME-DE","name":"Acme GmbH","jurisdiction":"DE","functional_unit":"EUR","formed":"2019-04-01","dissolved":"2018-01-01"}"#,
    );
    let (code, out, _) = run(&["entity", "add", &backwards]);
    assert_eq!(code, 2, "{out}");
    // One functional currency per book (plan §0.4): a EUR subsidiary is
    // its own book, consolidated.
    let euro = write(
        &dir,
        "euro.json",
        r#"{"code":"ACME-DE","name":"Acme GmbH","jurisdiction":"DE","functional_unit":"EUR","formed":"2019-04-01"}"#,
    );
    let (code, out, _) = run(&["entity", "add", &euro]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-003"), "{out}");
    let gmbh = write(
        &dir,
        "gmbh.json",
        r#"{"code":"ACME-DE","name":"Acme GmbH","jurisdiction":"DE","functional_unit":"USD","formed":"2019-04-01"}"#,
    );
    let (code, out, err) = run(&["entity", "add", &gmbh]);
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, out, _) = run(&["entity", "list"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("legal_entities"));
    let listed = doc(&out);
    let entities = arr(&listed, "entities");
    assert_eq!(entities.len(), 2, "{out}");
    assert_eq!(text(&entities[0], "code"), "ACME");
    assert_eq!(text(&entities[0], "jurisdiction"), "US-DE");
    assert_eq!(text(&entities[0], "formed"), "2015-06-01");
    assert_eq!(text(&entities[1], "code"), "ACME-DE");
    assert_eq!(text(&entities[1], "jurisdiction"), "DE");
    assert_eq!(text(&entities[1], "functional_unit"), "USD");

    // The holding owns the subsidiary: legal entities are relationship ends.
    let (code, out, err) = run(&[
        "party",
        "relate",
        "ACME",
        "ACME-DE",
        "--kind",
        "owns",
        "--basis",
        "equity_voting",
        "--valid-from",
        "2019-04-01",
        "--pct",
        "100/100",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");

    // A vendor's QuickBooks id binds once; the same id cannot name another vertex.
    let vendor = write(
        &dir,
        "vendor.json",
        r#"{"code":"V-17","kind":"Vendor","name":"Acme Supplies"}"#,
    );
    assert_eq!(run(&["party", "add", &vendor]).0, 0);
    let (code, out, err) = run(&["party", "bind", "V-17", "--external-id", "qbo:55"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "object"), Some("external_id"));
    assert_eq!(field(&out, "code"), Some("V-17"));
    assert!(
        !out.contains("qbo:55"),
        "the id is sealed, never echoed: {out}"
    );
    let (code, again, _) = run(&["party", "bind", "V-17", "--external-id", "qbo:55"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(field(&again, "already_recorded"), Some("true"), "{again}");
    let (code, out, _) = run(&["party", "bind", "ACME-DE", "--external-id", "qbo:55"]);
    assert_eq!(code, 6, "one (system, id) names one vertex: {out}");
    let (code, out, _) = run(&["party", "bind", "V-17", "--external-id", "qbo"]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = run(&["party", "bind", "NOBODY", "--external-id", "qbo:56"]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = run(&["party", "bind", "V-17", "--external-id", "qbo"]);
    assert!(
        code == 2 && !out.contains("`qbo`"),
        "a malformed id is not echoed: {out}"
    );
    // Codes are unique within a kind, not across kinds: a party coded like
    // the legal entity ACME makes the code ambiguous, and a vertex id names
    // exactly one target.
    let intercompany = write(
        &dir,
        "acme-party.json",
        r#"{"code":"ACME","kind":"RelatedEntity","name":"Acme Holdings"}"#,
    );
    let (code, out, err) = run(&["party", "add", &intercompany]);
    assert_eq!(code, 0, "{out}\n{err}");
    let (code, out, _) = run(&[
        "party",
        "bind",
        "ACME",
        "--external-id",
        "lei:5299001ABCDEF",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("more than one target"), "{out}");
    assert!(!out.contains("5299001ABCDEF"), "never echoed: {out}");
    let (code, out, err) = run(&["party", "bind", &acme, "--external-id", "lei:5299001ABCDEF"]);
    assert_eq!(code, 0, "{out}\n{err}");
    // `target` names the binding's external-id vertex; the vertex id bound
    // the legal entity, not the like-coded party.
    assert_eq!(field(&out, "code"), Some(acme.as_str()), "{out}");
    let (code, out, _) = run(&["entity", "list"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let bound = arr(&listed, "entities")
        .iter()
        .find(|e| text(e, "vid") == acme)
        .expect("the bound entity is listed");
    assert_eq!(bound.get("external_ids"), Some(&Json::Int(1)), "{out}");
    Ok(())
}

/// fa-lzrn: a party's identifier set (its bank details) is replaced under a
/// named change; the values are sealed and never echoed; an exact retry is
/// the recorded change; the same change id with other values is a conflict.
/// `fa party ownership` (plan §4.5): the effective stake is the exact sum
/// over simple OWNS paths of the product of their stakes, from relationships
/// valid on the day; --max-depth bounds the chains; nothing reaches before
/// the first relationship starts.
#[test]
fn effective_ownership_sums_owns_paths_exactly_on_a_day() -> std::io::Result<()> {
    let (book, _ev, dir) = envelope_book("rea-ownership")?;
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, _) = fa(Some(&book), args);
        (code, out)
    };
    for (code, kind) in [
        ("A", "BeneficialOwner"),
        ("H", "RelatedEntity"),
        ("S", "RelatedEntity"),
    ] {
        let path = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"{kind}","name":"Party {code}"}}"#),
        );
        let (status, out) = run(&["party", "add", &path, "--json"]);
        assert_eq!(status, 0, "{out}");
    }
    for (from, to, pct, basis, from_day) in [
        ("A", "H", "60/100", "beneficial_ownership", "2026-01-01"),
        ("H", "S", "50/100", "equity_voting", "2026-01-01"),
        ("A", "S", "10/100", "beneficial_ownership", "2026-03-01"),
    ] {
        let (status, out) = run(&[
            "party",
            "relate",
            from,
            to,
            "--kind",
            "owns",
            "--basis",
            basis,
            "--pct",
            pct,
            "--valid-from",
            from_day,
            "--json",
        ]);
        assert_eq!(status, 0, "{out}");
    }
    let stake = |extra: &[&str]| -> String {
        let mut args = vec!["party", "ownership", "A", "S", "--json"];
        args.extend_from_slice(extra);
        let (status, out) = run(&args);
        assert_eq!(status, 0, "{args:?}: {out}");
        assert_eq!(field(&out, "event"), Some("effective_ownership"), "{out}");
        field(&out, "stake").unwrap_or_default().to_string()
    };
    // Through H only: 6/10 x 5/10.
    assert_eq!(stake(&["--as-of", "2026-02-15"]), "3/10");
    // The direct tenth joins from March: 3/10 + 1/10.
    assert_eq!(stake(&["--as-of", "2026-03-15"]), "2/5");
    assert_eq!(
        stake(&["--as-of", "2026-03-15", "--max-depth", "1"]),
        "1/10"
    );
    assert_eq!(stake(&["--as-of", "2025-12-31"]), "0/1");
    // Usage: no day, the same party twice, a depth out of range, an
    // unknown party.
    for bad in [
        vec!["party", "ownership", "A", "S", "--json"],
        vec![
            "party",
            "ownership",
            "A",
            "A",
            "--as-of",
            "2026-03-15",
            "--json",
        ],
        vec![
            "party",
            "ownership",
            "A",
            "S",
            "--as-of",
            "2026-03-15",
            "--max-depth",
            "0",
            "--json",
        ],
        vec![
            "party",
            "ownership",
            "A",
            "Z",
            "--as-of",
            "2026-03-15",
            "--json",
        ],
    ] {
        let (status, out) = run(&bad);
        assert_eq!(status, 2, "{bad:?}: {out}");
    }
    Ok(())
}

#[test]
fn party_identifiers_are_replaced_under_a_named_change_and_never_echoed() -> std::io::Result<()> {
    let dir = tmp("identifiers")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Identifiers Co"]).0,
        0
    );
    let vendor = write(
        &dir,
        "vendor.json",
        r#"{"code":"V-17","kind":"Vendor","name":"Acme Supplies"}"#,
    );
    assert_eq!(fa(Some(&book), &["party", "add", &vendor, "--json"]).0, 0);
    let run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.push("--json");
        fa(Some(&book), &full)
    };
    let change = [
        "party",
        "identifiers",
        "V-17",
        "--identifier",
        "bank_routing=021000021",
        "--identifier",
        "bank_account=4417123456",
        "--key",
        "chg-1",
    ];
    let (code, out, err) = run(&change);
    assert_eq!(code, 0, "{out}\n{err}");
    let recorded = doc(&out);
    assert_eq!(text(&recorded, "object"), "party_identifiers");
    assert_eq!(text(&recorded, "code"), "V-17");
    assert_eq!(recorded.get("already_recorded"), Some(&Json::Bool(false)));
    for secret in ["021000021", "4417123456"] {
        assert!(
            !out.contains(secret) && !err.contains(secret),
            "an identifier value is never echoed: {out}\n{err}"
        );
    }
    let (code, out, _) = run(&change);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    let (code, out, err) = run(&[
        "party",
        "identifiers",
        "V-17",
        "--identifier",
        "bank_account=9999999999",
        "--key",
        "chg-1",
    ]);
    assert_eq!(code, 6, "one change id names one change: {out}\n{err}");
    assert!(!out.contains("9999999999") && !err.contains("9999999999"));
    let clear = ["party", "identifiers", "V-17", "--clear", "--key", "chg-2"];
    let (code, out, _) = run(&clear);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(false)));
    let (code, out, _) = run(&clear);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    // A retry is judged against what its own change recorded, never the
    // party's current set: chg-1 is still its recorded change after the
    // clear, and chg-2 under chg-1's values is a conflict.
    let (code, out, _) = run(&change);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        doc(&out).get("already_recorded"),
        Some(&Json::Bool(true)),
        "an exact retry after a later change is still the recorded change: {out}"
    );
    let (code, out, _) = run(&[
        "party",
        "identifiers",
        "V-17",
        "--identifier",
        "bank_routing=021000021",
        "--identifier",
        "bank_account=4417123456",
        "--key",
        "chg-2",
    ]);
    assert_eq!(code, 6, "chg-2 recorded a clear: {out}");
    for (args, why) in [
        (
            vec![
                "party",
                "identifiers",
                "V-17",
                "--identifier",
                "bank_account=1",
            ],
            "no --key",
        ),
        (
            vec!["party", "identifiers", "V-17", "--key", "chg-3"],
            "neither --identifier nor --clear",
        ),
        (
            vec![
                "party",
                "identifiers",
                "V-17",
                "--clear",
                "--identifier",
                "a=1",
                "--key",
                "chg-3",
            ],
            "both --identifier and --clear",
        ),
        (
            vec![
                "party",
                "identifiers",
                "V-17",
                "--identifier",
                "bank_account",
                "--key",
                "chg-3",
            ],
            "no value",
        ),
        (
            vec![
                "party",
                "identifiers",
                "V-17",
                "--identifier",
                "a=1",
                "--identifier",
                "a=2",
                "--key",
                "chg-3",
            ],
            "a name twice",
        ),
        (
            vec![
                "party",
                "identifiers",
                "NOPE",
                "--identifier",
                "a=1",
                "--key",
                "chg-3",
            ],
            "an unknown party",
        ),
    ] {
        let (code, out, _) = run(&args);
        assert_eq!(code, 2, "{why}: {out}");
    }
    Ok(())
}

/// The whole history's recorded rows replay into a fresh scratch book that
/// agrees with the source commit by commit (`fa verify replay`).
#[test]
fn verify_replay_re_performs_the_history_into_an_independent_book() -> std::io::Result<()> {
    let dir = tmp("replay")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Replay Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let rent = write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"rent","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"1500.00 USD"}},{{"side":"credit","account":"1000","amount":"1500.00 USD"}}]}}"#
        ),
    );
    assert_eq!(fa(Some(&book), &["post", "--intent", &rent]).0, 0);
    let run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.push("--json");
        fa(Some(&book), &full)
    };
    let (code, out, err) = run(&["verify", "replay"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let replayed = doc(&out);
    assert!(int(&replayed, "pairs_checked").unwrap_or(0) > 0, "{out}");
    assert!(int(&replayed, "entries_checked").unwrap_or(0) >= 1, "{out}");
    assert_eq!(
        int(&replayed, "pairs_checked"),
        int(&replayed, "commits"),
        "every replayed commit is checked: {out}"
    );
    assert_eq!(
        run(&["verify", "replay", "--period", "FY2026-P03"]).0,
        2,
        "replay covers the whole history; it takes no period filter"
    );
    assert_eq!(
        run(&["verify", "replay", "--branch", "scenario:no-such-scenario"]).0,
        2,
        "raw journal verification selects trunk before opening a scenario"
    );
    Ok(())
}

/// Plan §15.3, Appendix B Replace (bead fa-i7e): `fa replace` is `fa
/// reverse --replace-with`. The exact Reversal and the corrected Replacement
/// commit as one pair, and a retry through `fa reverse` is that same pair,
/// recorded. A dry run plans the pair and writes nothing. Planted: no
/// corrected entry, two of them, and a draft are each refused before any
/// write. Without the corrected entry, `fa replace` would be a bare reversal.
#[test]
fn replace_posts_the_reversal_and_its_replacement_as_one_pair() -> std::io::Result<()> {
    let dir = tmp("replace-sugar")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Replace Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let intent = write(
        &dir,
        "entry.json",
        r#"{"effective_date":"2026-03-15","description":"rent","idempotency_key":"rent-1","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let posted = ok(&["post", "--intent", &intent, "--evidence", &ev, "--json"]);
    let vid = field(&posted, "vid").unwrap().to_string();
    let corrected = write(
        &dir,
        "corrected.json",
        r#"{"description":"rent, corrected","legs":[{"side":"debit","account":"6000","amount":"12.00 USD"},{"side":"credit","account":"1000","amount":"12.00 USD"}]}"#,
    );
    let tb = || report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let before = tb();

    // Planted: refused before anything is published.
    for (what, extra, expected_code) in [
        ("no corrected entry", vec![], 2),
        (
            "two corrected entries",
            vec![
                "--intent",
                corrected.as_str(),
                "--intent",
                corrected.as_str(),
            ],
            2,
        ),
        (
            "an unknown draft",
            vec!["--intent", corrected.as_str(), "--draft", "d1"],
            3,
        ),
    ] {
        let mut args = vec!["replace", vid.as_str(), "--reason", "WrongAmount"];
        args.extend(extra);
        args.extend(["--evidence", ev.as_str(), "--json"]);
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, expected_code, "{what}: {out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{what}: {out}");
        if expected_code == 3 {
            assert!(out.contains("FA-REF-157"), "{what}: {out}");
        }
    }
    let (_, out, _) = fa(
        Some(&book),
        &["replace", vid.as_str(), "--reason", "WrongAmount", "--json"],
    );
    assert!(
        out.contains("--intent") && out.contains("fa reverse"),
        "the refusal names the corrected entry and the bare reversal: {out}"
    );
    // A dry run plans both members and writes nothing.
    let planned = ok(&[
        "replace",
        vid.as_str(),
        "--reason",
        "WrongAmount",
        "--intent",
        corrected.as_str(),
        "--evidence",
        &ev,
        "--dry-run",
        "--json",
    ]);
    assert_eq!(
        field(&planned, "event"),
        Some("replacement_plan"),
        "{planned}"
    );
    assert_eq!(tb(), before, "nothing refused or planned is written");

    let out = ok(&[
        "replace",
        vid.as_str(),
        "--reason",
        "WrongAmount",
        "--intent",
        corrected.as_str(),
        "--evidence",
        &ev,
        "--json",
    ]);
    assert_eq!(field(&out, "event"), Some("corrected"), "{out}");
    assert_eq!(field(&out, "target"), Some(vid.as_str()));
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    let reversal = field(&out, "reversal").unwrap().to_string();
    let replacement = field(&out, "replacement").unwrap().to_string();
    for (entry, kind) in [(&reversal, "Reverses"), (&replacement, "Replaces")] {
        let shown = doc(&ok(&["entry", "show", entry, "--json"]));
        let lineage = arr(&shown, "supersedes");
        assert_eq!(lineage.len(), 1, "{entry}");
        assert_eq!(text(&lineage[0], "entry"), vid);
        assert_eq!(text(&lineage[0], "kind"), kind);
    }
    let after = tb();
    let row = after
        .split('{')
        .find(|row| field(row, "code") == Some("6000"))
        .expect("rent row");
    assert_eq!(field(row, "net"), Some("12.00 USD"), "{after}");

    // The same pair through fa reverse is the recorded one.
    let again = ok(&[
        "reverse",
        vid.as_str(),
        "--reason",
        "WrongAmount",
        "--replace-with",
        corrected.as_str(),
        "--evidence",
        &ev,
        "--json",
    ]);
    assert_eq!(field(&again, "already_recorded"), Some("true"), "{again}");
    assert_eq!(field(&again, "reversal"), Some(reversal.as_str()));
    assert_eq!(field(&again, "replacement"), Some(replacement.as_str()));
    assert_eq!(tb(), after);
    Ok(())
}

/// A payment entered for the wrong day, and then for the wrong bill, is
/// corrected with `fa replace` although no amount or account changes. A
/// replacement that repeats the entry is still refused.
#[test]
fn a_payment_for_the_wrong_day_or_the_wrong_bill_is_replaced() -> std::io::Result<()> {
    let dir = tmp("replace-payment")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Payment Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, day: &str, legs: &str| -> String {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(r#"{{"effective_date":"{day}","idempotency_key":"{key}","legs":[{legs}]}}"#),
        );
        let out = ok(&["post", "--intent", &intent, "--evidence", &ev, "--json"]);
        field(&out, "vid").unwrap().to_string()
    };
    let bill = r#"{"side":"credit","account":"2000","amount":"100.00 USD"},{"side":"debit","account":"6000","amount":"100.00 USD"}"#;
    let first = post("bill-1", "2026-03-02", bill);
    let second = post("bill-2", "2026-03-02", bill);
    let pays = |bill: &str| {
        format!(
            r#"{{"side":"credit","account":"1000","amount":"100.00 USD"}},{{"side":"debit","account":"2000","amount":"100.00 USD","settles":[{{"entry":"{bill}","ordinal":0,"amount":"100.00 USD"}}]}}"#
        )
    };
    let payment = post("payment", "2026-03-03", &pays(&first));
    let replace = |target: &str, key: &str, day: &str, bill: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{day}","idempotency_key":"{key}","legs":[{}]}}"#,
                pays(bill)
            ),
        );
        fa(
            Some(&book),
            &[
                "replace",
                target,
                "--reason",
                "DataEntryError",
                "--intent",
                &intent,
                "--evidence",
                &ev,
                "--json",
            ],
        )
    };
    // The bills still open at the end of March.
    let unpaid = || -> Vec<String> {
        let aging = doc(&ok(&[
            "aging",
            "--as-of",
            "2026-03-31",
            "--account",
            "2000",
            "--json",
        ]));
        arr(&aging, "items")
            .iter()
            .map(|item| text(item, "entry").to_string())
            .collect()
    };
    assert_eq!(unpaid(), std::slice::from_ref(&second));

    let (code, out, err) = replace(&payment, "the-same", "2026-03-03", &first);
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(out.contains("nothing is replaced"), "{out}");

    let (code, out, err) = replace(&payment, "right-day", "2026-03-12", &first);
    assert_eq!(code, 0, "{out}\n{err}");
    let dated = field(&out, "replacement").unwrap().to_string();
    let shown = doc(&ok(&["entry", "show", &dated, "--json"]));
    assert_eq!(text(&shown, "effective_date"), "2026-03-12");
    assert_eq!(
        unpaid(),
        std::slice::from_ref(&second),
        "the same bill stays paid"
    );

    let (code, out, err) = replace(&dated, "right-bill", "2026-03-12", &second);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(unpaid(), [first], "the other bill is paid now");
    Ok(())
}

/// Plan §15.3, Appendix B (bead fa-i7e): `fa post-reserve` posts part of a
/// two-leg hold (each leg at most what it reserved; the rest released) and
/// `fa void-reserve` releases a whole hold, which is dangerous and needs
/// --yes. Both are Resolutions through `fa post`'s path, so a retry is the
/// recorded entry. Planted: posting more than the hold reserved, a hold of
/// three legs, a void without --yes and a void with an amount are each
/// refused with nothing written.
#[test]
fn post_reserve_and_void_reserve_resolve_two_leg_holds() -> std::io::Result<()> {
    let dir = tmp("reserve-sugar")?;
    let book = dir.join("book");
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Reserve Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let hold = |key: &str, legs: &str| {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{legs}]}}"#
            ),
        );
        let out = ok(&["reserve", "--intent", &path, "--evidence", &ev, "--json"]);
        field(&out, "vid").unwrap().to_string()
    };
    let two = r#"{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1000","amount":"80.00 USD"}"#;
    let rent = |out: &str| {
        let tb = doc(out);
        arr(&tb, "rows")
            .iter()
            .find(|row| text(row, "code") == "6000")
            .map(|row| {
                (
                    text(row, "net").to_string(),
                    text(row, "debits_pending").to_string(),
                )
            })
    };
    let tb = || ok(&["tb", "--period", "FY2026-P03", "--json"]);
    let head = || {
        let (_, out, _) = fa(Some(&book), &["book", "info", "--json"]);
        doc(&out)
            .get("coordinate")
            .and_then(|c| c.get("known_at").cloned())
    };

    // 80.00 reserved; 60.00 posted, the other 20.00 released.
    let first = hold("rent-hold", two);
    assert_eq!(
        rent(&tb()),
        Some(("0.00 USD".into(), "80.00 USD".into())),
        "the hold is pending"
    );
    let post = [
        "post-reserve",
        first.as_str(),
        "--date",
        "2026-03-20",
        "--amount",
        "60.00 USD",
        "--json",
    ];
    let posted = ok(&post);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");
    assert_eq!(
        rent(&tb()),
        Some(("60.00 USD".into(), "0.00 USD".into())),
        "60.00 posted, the rest released"
    );
    let again = ok(&post);
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");

    // A void releases a whole hold, only with --yes.
    let second = hold("deposit-hold", two);
    let before = head();
    let void = [
        "void-reserve",
        second.as_str(),
        "--date",
        "2026-03-21",
        "--json",
    ];
    let (code, out, err) = run(&void);
    assert_ne!(code, 0, "a void needs --yes: {out}\n{err}");
    assert_eq!(head(), before, "the refused void writes nothing");
    let mut confirmed = void.to_vec();
    confirmed.push("--yes");
    let voided = ok(&confirmed);
    assert_eq!(field(&voided, "event"), Some("posted"), "{voided}");
    assert_eq!(
        rent(&tb()),
        Some(("60.00 USD".into(), "0.00 USD".into())),
        "the void posts nothing and releases the hold"
    );

    // Planted negatives.
    let third = hold("big-hold", two);
    let three = hold(
        "split-hold",
        r#"{"side":"debit","account":"6000","amount":"30.00 USD"},{"side":"credit","account":"1000","amount":"20.00 USD"},{"side":"credit","account":"2000","amount":"10.00 USD"}"#,
    );
    let before = head();
    for (what, argv) in [
        (
            "more than reserved",
            vec![
                "post-reserve",
                third.as_str(),
                "--date",
                "2026-03-22",
                "--amount",
                "90.00 USD",
                "--json",
            ],
        ),
        (
            "three legs",
            vec![
                "post-reserve",
                three.as_str(),
                "--date",
                "2026-03-22",
                "--amount",
                "10.00 USD",
                "--json",
            ],
        ),
        (
            "void with an amount",
            vec![
                "void-reserve",
                third.as_str(),
                "--date",
                "2026-03-22",
                "--amount",
                "1.00 USD",
                "--yes",
                "--json",
            ],
        ),
    ] {
        let (code, out, err) = run(&argv);
        assert_ne!(code, 0, "{what}: {out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{what}: {out}");
    }
    assert_eq!(head(), before, "no refused resolution writes");
    Ok(())
}

/// A batch whose size makes it slow says so before the wait begins, and `fa
/// batch --help` says it too. The first member is refused, so nothing is
/// staged and the test need not wait (fa-aych).
#[test]
fn a_long_batch_is_announced_before_the_wait() -> std::io::Result<()> {
    const SAID: &str = "warning: a batch of 251 entries takes a while";
    let dir = tmp("long-batch")?;
    let book = dir.join("book");
    let (code, out, err) = fa(Some(&book), &["book", "create", "--name", "Long Batch Co"]);
    assert_eq!(code, 0, "{out}\n{err}");
    for (members, slow) in [(250, false), (251, true)] {
        let intents = vec![r#"{"unknown_field":1}"#; members].join(",");
        let batch = write(
            &dir,
            &format!("batch-{members}.json"),
            &format!(r#"{{"idempotency_key":"long","intents":[{intents}]}}"#),
        );
        let (code, out, err) = fa(Some(&book), &["batch", "--intent", &batch]);
        assert_eq!(code, 2, "{members}: {out}\n{err}");
        assert_eq!(err.contains(SAID), slow, "{members}: {err}");
        assert_eq!(err.contains("takes a while"), slow, "{members}: {err}");
    }
    let (code, out, err) = fa(None, &["batch", "--help"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("Post about 100 at a time"), "{out}");
    Ok(())
}

/// Plan §15.3, Appendix B (bead fa-i7e): `fa accrue` and `fa defer` post an
/// Adjusting entry with its scheduled reversal, from two-leg flags or from an
/// intent of any legs, and `fa batch` posts a PostBatch, all through `fa
/// post`'s path: a dry run writes nothing, a retry is the recorded entry.
/// Planted: a float amount, an intent mixed with leg flags, a class the verb
/// does not post, one account on both sides, and a single entry intent to
/// `fa batch` are each refused with nothing written.
#[test]
fn accrue_defer_and_batch_post_through_the_post_path() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let dir = tmp("adjusting")?;
    let book = dir.join("book");
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Adjusting Co",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2100","name":"Accrued liabilities","type":"Liability","unit":"USD"},{"code":"2400","name":"Unearned revenue","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6100","name":"Utilities","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let read = |vid: &str| {
        let handle = Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
        let (entry, _) = handle
            .read_entry(
                &read_cap,
                fgdb_types::VId(u128::from_str_radix(vid, 16).unwrap()),
            )
            .unwrap()
            .unwrap()
            .expect("posted entry");
        entry
    };
    let head = || {
        let (_, out, _) = fa(Some(&book), &["book", "info", "--json"]);
        doc(&out)
            .get("coordinate")
            .and_then(|c| c.get("known_at").cloned())
    };
    let accrual: Vec<&str> = vec![
        "accrue",
        "--date",
        "2026-03-31",
        "--debit",
        "6100",
        "--credit",
        "2100",
        "--amount",
        "1500.00 USD",
        "--reverse-on",
        "2026-04-01",
        "--description",
        "March utilities",
        "--evidence",
        &ev,
        "--json",
    ];

    // A dry run returns the plan and writes nothing.
    let before = head();
    let mut dry = accrual.clone();
    dry.push("--dry-run");
    let planned = ok(&dry);
    assert_eq!(field(&planned, "event"), Some("plan"), "{planned}");
    assert_eq!(head(), before, "a dry run writes nothing");

    // The accrual posts an Adjusting entry scheduled to reverse on April 1.
    let posted = ok(&accrual);
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");
    let vid = field(&posted, "vid").unwrap().to_string();
    let entry = read(&vid);
    assert_eq!(entry.proposal.class, fa_model::EntryClass::ADJUSTING);
    assert_eq!(
        fa_journal::schedule::auto_reverse(&entry.proposal).unwrap(),
        Some((
            fa_time::DateDay::parse("2026-04-01").unwrap(),
            fa_journal::schedule::RULE_EXACT_NEGATION
        ))
    );
    // Its default key makes a retry the recorded entry.
    let again = ok(&accrual);
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    assert_eq!(field(&again, "vid"), Some(vid.as_str()));

    // A deferral from an intent of any legs; class may be omitted.
    let deferral = write(
        &dir,
        "deferral.json",
        r#"{"effective_date":"2026-03-31","idempotency_key":"unearned-april","description":"April subscription billed in March","reverse_on":"2026-04-01","legs":[{"side":"debit","account":"4000","amount":"1200.00 USD"},{"side":"credit","account":"2400","amount":"1200.00 USD"}]}"#,
    );
    let deferred = ok(&["defer", "--intent", &deferral, "--evidence", &ev, "--json"]);
    let entry = read(field(&deferred, "vid").unwrap());
    assert_eq!(entry.proposal.class, fa_model::EntryClass::ADJUSTING);
    assert!(
        fa_journal::schedule::auto_reverse(&entry.proposal)
            .unwrap()
            .is_some()
    );

    // A batch posts both members atomically.
    let member = |key: &str, amount: &str| {
        format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6100","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
        )
    };
    let batch = write(
        &dir,
        "batch.json",
        &format!(
            r#"{{"idempotency_key":"utilities-batch","intents":[{},{}]}}"#,
            member("u1", "10.00"),
            member("u2", "20.00")
        ),
    );
    let batched = ok(&["batch", "--intent", &batch, "--json"]);
    assert_eq!(field(&batched, "event"), Some("batch_posted"), "{batched}");
    assert_eq!(arr(&doc(&batched), "members").len(), 2, "{batched}");

    // Planted negatives: each refused, nothing written.
    let before = head();
    let single = write(&dir, "single.json", &member("u3", "5.00"));
    let original = write(
        &dir,
        "original.json",
        r#"{"class":"Original","effective_date":"2026-03-31","idempotency_key":"not-adjusting","legs":[{"side":"debit","account":"6100","amount":"1.00 USD"},{"side":"credit","account":"2100","amount":"1.00 USD"}]}"#,
    );
    for (what, argv) in [
        (
            "float amount",
            vec![
                "accrue",
                "--date",
                "2026-03-31",
                "--debit",
                "6100",
                "--credit",
                "2100",
                "--amount",
                "1.5e3 USD",
                "--evidence",
                &ev,
                "--json",
            ],
        ),
        (
            "intent and leg flags",
            vec![
                "accrue",
                "--intent",
                &deferral,
                "--debit",
                "6100",
                "--evidence",
                &ev,
                "--json",
            ],
        ),
        (
            "class mismatch",
            vec!["defer", "--intent", &original, "--evidence", &ev, "--json"],
        ),
        (
            "same account",
            vec![
                "accrue",
                "--date",
                "2026-03-31",
                "--debit",
                "6100",
                "--credit",
                "6100",
                "--amount",
                "1.00 USD",
                "--evidence",
                &ev,
                "--json",
            ],
        ),
        (
            "single entry to batch",
            vec!["batch", "--intent", &single, "--json"],
        ),
    ] {
        let (code, out, err) = run(&argv);
        assert_ne!(code, 0, "{what}: {out}\n{err}");
        assert_eq!(field(&out, "event"), Some("error"), "{what}: {out}");
    }
    assert_eq!(head(), before, "no refused command writes");
    Ok(())
}

/// Plan §15.3, Appendix B (bead fa-i7e, scoreboard WF-RQ-02): `fa invoice`
/// and `fa bill` build the Original entry from their lines (quantity times
/// unit price, exactly) and post it through `fa post`'s path: a dry run
/// returns the plan and writes nothing, the post lands, a retry is the
/// recorded entry, and the control leg names the party. Nothing is
/// inferred: no tax, no default account, no float.
#[test]
fn invoice_and_bill_post_typed_documents_through_the_post_path() -> std::io::Result<()> {
    let dir = tmp("typed")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Typed Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Hosting","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    // The evidence is listed as metadata (kind, grade, size), never bytes.
    let (code, out, _) = fa(
        Some(&book),
        &["document", "list", "--kind", "Invoice", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    assert_eq!(int(&listed, "count"), Some(1), "{out}");
    let held = &arr(&listed, "documents")[0];
    assert_eq!(text(held, "oid"), ev);
    assert_eq!(text(held, "grade"), "HumanUpload");
    assert!(
        !out.contains("cli fixture source document"),
        "metadata only: {out}"
    );
    let (code, out, _) = fa(
        Some(&book),
        &["document", "list", "--kind", "Bill", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(int(&doc(&out), "count"), Some(0), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["document", "list", "--kind", "Nope", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    for (code, kind) in [("C-17", "Customer"), ("V-17", "Vendor"), ("V-18", "Vendor")] {
        let party = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{code} Ltd"}}"#),
        );
        assert_eq!(fa(Some(&book), &["party", "add", &party, "--json"]).0, 0);
    }
    let invoice = |party: &str, extra: &[&str]| {
        let mut args = vec![
            "invoice",
            "--party",
            party,
            "--number",
            "10442",
            "--date",
            "2026-03-14",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            r#"qty=10 unit_price="125.00 USD" item=SKU-9 product=Widgets"#,
            "--line",
            r#"amount="40.00 USD" description=Delivery"#,
            "--evidence",
            ev.as_str(),
        ];
        args.extend_from_slice(extra);
        args.push("--json");
        fa(Some(&book), &args)
    };
    let tb = || report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let before = tb();

    // The dry run is the plan: legs derived from the lines, nothing written.
    let (code, out, err) = invoice("C-17", &["--dry-run"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("plan"), "{out}");
    let planned = doc(&out);
    let legs: Vec<(String, String, String)> = arr(&planned, "legs")
        .iter()
        .map(|l| {
            (
                text(l, "account").to_string(),
                text(l, "side").to_string(),
                text(l, "amount").to_string(),
            )
        })
        .collect();
    assert_eq!(
        legs,
        vec![
            ("1200".into(), "debit".into(), "1290.00 USD".into()),
            ("4000".into(), "credit".into(), "1250.00 USD".into()),
            ("4000".into(), "credit".into(), "40.00 USD".into()),
        ],
        "{out}"
    );
    assert_eq!(tb(), before, "a dry run writes nothing");

    let (code, out, err) = invoice("C-17", &[]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    let vid = field(&out, "vid").unwrap_or_default().to_string();
    let (code, again, _) = invoice("C-17", &[]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    let after = tb();
    let row = |code: &str| {
        after
            .split('{')
            .find(|row| field(row, "code") == Some(code))
            .map(str::to_string)
            .unwrap_or_default()
    };
    assert_eq!(field(&row("1200"), "net"), Some("1290.00 USD"), "{after}");
    assert_eq!(field(&row("4000"), "net"), Some("-1290.00 USD"), "{after}");
    let (code, shown, _) = fa(Some(&book), &["entry", "show", &vid, "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Invoice 10442, C-17"), "{shown}");

    // The control leg names the party, so an unknown party is refused by
    // the kernel before anything is written.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "invoice",
            "--party",
            "NOBODY",
            "--number",
            "1",
            "--date",
            "2026-03-14",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            r#"amount="1.00 USD""#,
            "--evidence",
            ev.as_str(),
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");

    let (code, out, err) = fa(
        Some(&book),
        &[
            "bill",
            "--party",
            "V-17",
            "--number",
            "B-77",
            "--date",
            "2026-03-20",
            "--payable",
            "2000",
            "--line",
            r#"amount="300.00 USD" account=6000 item=hosting"#,
            "--evidence",
            ev.as_str(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    let after = tb();
    let net = |code: &str| {
        after
            .split('{')
            .find(|row| field(row, "code") == Some(code))
            .and_then(|row| field(row, "net").map(str::to_string))
    };
    assert_eq!(net("6000").as_deref(), Some("300.00 USD"), "{after}");
    assert_eq!(net("2000").as_deref(), Some("-300.00 USD"), "{after}");

    // A vendor numbers its own bills: another vendor's B-77 is another
    // document, never the first one's recorded entry. Lines with different
    // decimal places sum exactly.
    let (code, out, err) = fa(
        Some(&book),
        &[
            "bill",
            "--party",
            "V-18",
            "--number",
            "B-77",
            "--date",
            "2026-03-21",
            "--payable",
            "2000",
            "--expense",
            "6000",
            "--line",
            r#"amount="31.5 USD""#,
            "--line",
            r#"qty=3 unit_price="0.25 USD""#,
            "--evidence",
            ev.as_str(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(
        field(&out, "event"),
        Some("posted"),
        "another vendor's B-77: {out}"
    );
    let after = tb();
    let net = |code: &str| {
        after
            .split('{')
            .find(|row| field(row, "code") == Some(code))
            .and_then(|row| field(row, "net").map(str::to_string))
    };
    assert_eq!(net("6000").as_deref(), Some("332.25 USD"), "{after}");

    // A post_closed grant makes a typed document dangerous, as it makes
    // fa post: unconfirmed, it is refused before anything is written.
    let before = tb();
    let (code, out, _) = invoice("C-17", &["--key", "late-1", "--grant", "post_closed"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-007"), "{out}");
    assert_eq!(tb(), before, "an unconfirmed dangerous post writes nothing");

    // Planted negatives: nothing is inferred and nothing is written.
    for (line, extra, why) in [
        (
            r#"amount="1.00 USD" tax=VAT20"#,
            vec![],
            "tax needs a tax law",
        ),
        (r#"qty=2 unit_price="1.5e2 USD""#, vec![], "a float price"),
        (
            r#"qty=1.5 unit_price="2.00 USD""#,
            vec![],
            "a fractional quantity",
        ),
        (
            r#"amount="1.00 EUR""#,
            vec!["--line", r#"amount="1.00 USD""#],
            "two units",
        ),
        (
            r#"amount="1.00 USD" colour=red"#,
            vec![],
            "an unknown field",
        ),
        (r#"amount="0.00 USD""#, vec![], "a zero line"),
        (r#"amount="1.00 USD" item="#, vec![], "an empty value"),
        (
            r#"amount="1.00 USD""#,
            vec!["--entity", ""],
            "an empty legal entity",
        ),
    ] {
        let mut args = vec![
            "invoice",
            "--party",
            "C-17",
            "--number",
            "neg",
            "--date",
            "2026-03-14",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            line,
        ];
        args.extend(extra);
        args.extend(["--evidence", ev.as_str(), "--json"]);
        let (code, out, _) = fa(Some(&book), &args);
        assert_eq!(code, 2, "{why}: {out}");
    }
    let (code, out, _) = fa(
        Some(&book),
        &[
            "invoice",
            "--party",
            "C-17",
            "--date",
            "2026-03-14",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            r#"amount="1.00 USD""#,
            "--json",
        ],
    );
    assert_eq!(code, 2, "no number and no key: {out}");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "bill",
            "--party",
            "V-17",
            "--number",
            "B-78",
            "--date",
            "2026-03-20",
            "--payable",
            "2000",
            "--line",
            r#"amount="1.00 USD""#,
            "--json",
        ],
    );
    assert_eq!(code, 2, "a line with no account and no --expense: {out}");
    assert_eq!(tb(), before, "refused documents write nothing");
    Ok(())
}

/// Plan §15.3, §12.5 (beads fa-i7e, fa-zbne): `fa receipt` and `fa payment`
/// settle an invoice and a bill against cash, each control leg applying
/// itself to the open item it names, and the bank statement that shows
/// both movements reconciles with exact matches on their references.
#[test]
fn receipt_and_payment_settle_open_items_and_match_the_bank() -> std::io::Result<()> {
    let dir = tmp("settle")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Settle Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Hosting","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    for (code, kind) in [("C-17", "Customer"), ("V-17", "Vendor")] {
        let party = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{code} Ltd"}}"#),
        );
        assert_eq!(fa(Some(&book), &["party", "add", &party, "--json"]).0, 0);
    }
    let run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.extend(["--evidence", ev.as_str(), "--json"]);
        let (code, out, err) = fa(Some(&book), &full);
        (code, out, err)
    };
    let (code, out, err) = run(&[
        "invoice",
        "--party",
        "C-17",
        "--number",
        "10442",
        "--date",
        "2026-03-04",
        "--receivable",
        "1200",
        "--revenue",
        "4000",
        "--line",
        r#"amount="1250.00 USD""#,
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let invoice = field(&out, "vid").unwrap_or_default().to_string();
    let (code, out, err) = run(&[
        "bill",
        "--party",
        "V-17",
        "--number",
        "B-77",
        "--date",
        "2026-03-06",
        "--payable",
        "2000",
        "--expense",
        "6000",
        "--line",
        r#"amount="300.00 USD""#,
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let bill = field(&out, "vid").unwrap_or_default().to_string();

    let (code, out, err) = run(&[
        "receipt",
        "--party",
        "C-17",
        "--number",
        "WIRE-IN-1",
        "--date",
        "2026-03-05",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "1250.00 USD",
        "--applies",
        &invoice,
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    let receipt = field(&out, "vid").unwrap_or_default().to_string();
    let (code, out, err) = run(&[
        "payment",
        "--party",
        "V-17",
        "--number",
        "ACH-OUT-1",
        "--date",
        "2026-03-10",
        "--cash",
        "1000",
        "--payable",
        "2000",
        "--amount",
        "300.00 USD",
        "--applies",
        &format!("{bill}:0=300.00 USD"),
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let payment = field(&out, "vid").unwrap_or_default().to_string();

    // Both open items are settled.
    for (account, entry) in [("1200", &invoice), ("2000", &bill)] {
        let (code, out, _) = fa(Some(&book), &["open-items", "--account", account, "--json"]);
        assert_eq!(code, 0, "{out}");
        let items = doc(&out);
        let item = arr(&items, "items")
            .iter()
            .find(|i| text(i, "entry") == entry.as_str())
            .cloned()
            .unwrap_or(Json::Null);
        assert_eq!(text(&item, "open"), "0.00 USD", "{account}: {out}");
    }

    // Planted negatives: more than is open, and an unknown reference form.
    let (code, out, _) = run(&[
        "receipt",
        "--party",
        "C-17",
        "--number",
        "EXTRA-1",
        "--date",
        "2026-03-12",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "10.00 USD",
        "--applies",
        &invoice,
    ]);
    assert_eq!(code, 3, "nothing is open on the invoice: {out}");
    assert!(out.contains("FA-REF-072"), "{out}");
    let (code, out, _) = run(&[
        "receipt",
        "--party",
        "C-17",
        "--number",
        "ZERO-1",
        "--date",
        "2026-03-12",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "0.00 USD",
    ]);
    assert_eq!(code, 2, "a zero receipt moves nothing: {out}");
    let (code, out, _) = run(&[
        "receipt",
        "--party",
        "C-17",
        "--number",
        "EXTRA-2",
        "--date",
        "2026-03-12",
        "--cash",
        "1000",
        "--receivable",
        "1200",
        "--amount",
        "10.00 USD",
        "--applies",
        &format!("{invoice}:x"),
    ]);
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = run(&[
        "payment",
        "--party",
        "V-17",
        "--number",
        "EXTRA-3",
        "--date",
        "2026-03-12",
        "--cash",
        "1000",
        "--payable",
        "2000",
        "--amount",
        "10.0e1 USD",
    ]);
    assert_eq!(code, 2, "a float amount: {out}");

    // The bank shows both movements under their references. The receipt's
    // and the payment's numbers are their cash legs' memos, so fa bank
    // match proposes each line against exactly its entry.
    let stmt = write(
        &dir,
        "march-statement.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n\
1,OPER,USD,2026-03-31,0.00,950.00,2026-03-06,2026-03-06,CRDT,1250.00,C-17 Ltd,WIRE-IN-1\n\
1,OPER,USD,2026-03-31,0.00,950.00,2026-03-11,2026-03-11,DBIT,300.00,V-17 Ltd,ACH-OUT-1\n",
    );
    let (code, out, err) = fa(
        Some(&book),
        &[
            "bank",
            "import",
            &stmt,
            "--bank-format",
            "csv",
            "--account",
            "1000",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let manifest = text(&doc(&out), "manifest_oid").to_string();
    let (code, out, err) = fa(
        Some(&book),
        &[
            "bank",
            "match",
            "--import",
            &manifest,
            "--grant",
            "privileged",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let matched = doc(&out);
    assert_eq!(int(&matched, "proposed_count"), Some(2), "{out}");
    assert_eq!(int(&matched, "ambiguous_count"), Some(0), "{out}");
    assert_eq!(int(&matched, "unmatched_count"), Some(0), "{out}");
    let mut proposed: Vec<String> = arr(&matched, "proposals")
        .iter()
        .filter_map(|p| p.get("entry_ref").map(|r| text(r, "vid").to_string()))
        .collect();
    proposed.sort();
    let mut expected = vec![receipt, payment];
    expected.sort();
    assert_eq!(proposed, expected, "{out}");
    Ok(())
}

/// fa-k07b: a but-for scenario forks at a trunk sequence, runs counterfactual
/// intents only in its scratch materialization (every posting law runs
/// there again), and diffs exactly against trunk as known at the fork.
/// Trunk balances never move, and later trunk activity never leaks in.
#[test]
fn a_scenario_runs_counterfactual_intents_and_diffs_them_without_touching_trunk()
-> std::io::Result<()> {
    let dir = tmp("scenario")?;
    let book = dir.join("book");
    assert_eq!(
        fa(Some(&book), &["book", "create", "--name", "Scenario Co"]).0,
        0
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Hosting","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(fa(Some(&book), &["chart", "import", &chart]).0, 0);
    assert_eq!(
        fa(Some(&book), &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(fa(Some(&book), &["period", "open", "FY2026-P03"]).0, 0);
    let ev = source_doc(&dir, &book);
    let intent = |name: &str, key: &str, date: &str, debit: &str, credit: &str, amount: &str| {
        write(
            &dir,
            name,
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        )
    };
    let run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.push("--json");
        fa(Some(&book), &full)
    };
    let tb_rows = || {
        let (code, out, err) = run(&["tb", "--period", "FY2026-P03"]);
        assert_eq!(code, 0, "{out}\n{err}");
        arr(&doc(&out), "rows").to_vec()
    };
    let hosting = intent(
        "hosting.json",
        "hosting-1",
        "2026-03-02",
        "6000",
        "1000",
        "300.00",
    );
    let (code, out, err) = run(&["post", "--intent", &hosting]);
    assert_eq!(code, 0, "{out}\n{err}");
    let trunk_before = tb_rows();

    // Fork with an assumption document and a counterfactual start date; an
    // exact retry is the recorded fork at the same sequence.
    let fork = [
        "scenario",
        "fork",
        "but-for",
        "--from",
        "2026-03-10",
        "--evidence",
        ev.as_str(),
    ];
    let (code, out, err) = run(&fork);
    assert_eq!(code, 0, "{out}\n{err}");
    let forked = doc(&out);
    let fork_at = int(&forked, "fork_at");
    assert!(fork_at.is_some(), "{out}");
    assert_eq!(text(&forked, "from"), "2026-03-10");
    assert_eq!(arr(&forked, "assumptions"), [Json::Str(ev.clone())]);
    assert_eq!(forked.get("already_recorded"), Some(&Json::Bool(false)));
    let (code, out, _) = run(&fork);
    assert_eq!(code, 0, "{out}");
    let again = doc(&out);
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(int(&again, "fork_at"), fork_at);
    // Metamorphic (fa-k07b): a scenario with no intents diffs empty against
    // trunk at its fork.
    let (code, out, err) = run(&["scenario", "diff", "but-for", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let empty = doc(&out);
    assert_eq!(int(&empty, "intents"), Some(0), "{out}");
    assert!(arr(&empty, "rows").is_empty(), "{out}");

    // The counterfactual sale runs in the scenario, rehearsed there first.
    let sale = intent(
        "sale.json",
        "but-for-sale",
        "2026-03-15",
        "1000",
        "4000",
        "500.00",
    );
    let (code, out, err) = run(&["scenario", "run", "but-for", "--intent", &sale]);
    assert_eq!(code, 0, "{out}\n{err}");
    let ran = doc(&out);
    assert_eq!(int(&ran, "ordinal"), Some(1));
    assert_eq!(ran.get("rehearsed"), Some(&Json::Bool(true)));
    let (code, out, _) = run(&["scenario", "run", "but-for", "--intent", &sale]);
    assert_eq!(code, 0, "{out}");
    let retried = doc(&out);
    assert_eq!(retried.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retried.get("rehearsed"), Some(&Json::Bool(false)));
    assert_eq!(text(&retried, "entry"), text(&ran, "entry"));
    // Certified while the scenario holds one intent: the diff names its
    // certificate in the envelope, report_certificate follows, and the trunk
    // side is a native certificate at the fork.
    let (code, out, err) = run(&[
        "scenario",
        "diff",
        "but-for",
        "--period",
        "FY2026-P03",
        "--certify",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(field(lines[0], "event"), Some("scenario_diff"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certified = doc(lines[0]);
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid").to_string();
    assert_eq!(oid.len(), 64, "{out}");
    assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
    assert_eq!(text(&certificate, "output_format"), "fa:scenario-diff:v1");
    assert_eq!(
        int(&certificate, "known_at"),
        fork_at,
        "trunk certified at the fork"
    );
    assert_eq!(int(&certified, "intents"), Some(1));
    let one_intent: Vec<(&str, &str)> = arr(&certified, "rows")
        .iter()
        .map(|r| (text(r, "code"), text(r, "delta")))
        .collect();
    assert_eq!(
        one_intent,
        [("1000", "500.00 USD"), ("4000", "-500.00 USD")]
    );
    let certificate_hex = text(&certificate, "bytes").to_string();
    // Every posting verb reaches a scenario the same way: --scenario.
    let cost = intent(
        "cost.json",
        "but-for-cost",
        "2026-03-20",
        "6000",
        "1000",
        "120.00",
    );
    let (code, out, err) = run(&["post", "--intent", &cost, "--scenario", "but-for"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(int(&doc(&out), "ordinal"), Some(2));
    let cost_record = text(&doc(&out), "control_entry").to_string();
    assert_eq!(tb_rows(), trunk_before, "a scenario never posts to trunk");
    // Trunk moves on after the fork; the scenario is fixed at its fork.
    let later = intent(
        "later.json",
        "hosting-2",
        "2026-03-25",
        "6000",
        "1000",
        "50.00",
    );
    assert_eq!(run(&["post", "--intent", &later]).0, 0);

    // The diff is exactly the counterfactual, against trunk at the fork.
    let (code, out, err) = run(&["scenario", "diff", "but-for", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}\n{err}");
    let diff = doc(&out);
    let rows: Vec<(&str, &str)> = arr(&diff, "rows")
        .iter()
        .map(|r| (text(r, "code"), text(r, "delta")))
        .collect();
    assert_eq!(
        rows,
        [
            ("1000", "380.00 USD"),
            ("4000", "-500.00 USD"),
            ("6000", "120.00 USD")
        ],
        "{out}"
    );
    assert_eq!(int(&diff, "fork_at"), fork_at);
    assert_eq!(int(&diff, "intents"), Some(2));
    let hosting_row = &arr(&diff, "rows")[2];
    assert_eq!(
        text(hosting_row, "trunk_debits"),
        "300.00 USD",
        "trunk as known at the fork excludes the later bill"
    );
    assert_eq!(text(hosting_row, "scenario_debits"), "420.00 USD");
    assert_eq!(
        text(hosting_row, "pending_delta"),
        "0.00 USD",
        "pending amounts are diffed apart from posted ones"
    );
    let (code, repeat, _) = run(&["scenario", "diff", "but-for", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{repeat}");
    assert_eq!(doc(&repeat), diff, "a diff is deterministic");
    // The certificate still replays the one intent it covered: the scenario
    // re-materializes with exactly that prefix, though it now holds two and
    // trunk has moved on. Certifying again covers both: another certificate.
    let (code, out, err) = run(&["replay", &format!("C:{oid}")]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(field(&out, "event"), Some("scenario_diff"), "{out}");
    assert_eq!(field(&out, "certificate"), Some(oid.as_str()));
    assert_eq!(
        doc(&out),
        certified,
        "the replay reproduces the certified diff"
    );
    let (code, out, err) = run(&[
        "scenario",
        "diff",
        "but-for",
        "--period",
        "FY2026-P03",
        "--certify",
    ]);
    assert_eq!(code, 0, "{out}\n{err}");
    let both = doc(out.lines().next().unwrap_or_default());
    assert_eq!(int(&both, "intents"), Some(2));
    assert_eq!(arr(&both, "rows"), arr(&diff, "rows"));
    let both_oid = text(&doc(&out), "oid").to_string();
    assert_ne!(both_oid, oid, "a different intent prefix");
    // Status follows re-certification: trunk is fixed at the fork, so
    // trunk's later bill supersedes nothing, while the scenario's second
    // Plan record supersedes the one-intent certificate, which still
    // replays. The certificate covering both intents is current.
    let (code, out, err) = run(&["certificate", "status", &format!("C:{oid}")]);
    assert_eq!(code, 0, "{out}\n{err}");
    let status = doc(&out);
    assert_eq!(text(&status, "status"), "SupersededBy", "{out}");
    let superseding: Vec<&str> = arr(&status, "later_entries")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(superseding, [cost_record.as_str()], "{out}");
    assert_eq!(int(&status, "known_at"), fork_at, "{out}");
    assert_eq!(field(&out, "certificate"), Some(oid.as_str()));
    let (code, out, err) = run(&["certificate", "status", &format!("C:{both_oid}")]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "status"), "Current", "{out}");
    assert!(arr(&doc(&out), "later_entries").is_empty(), "{out}");
    // A certificate whose output was altered never replays (exit 8).
    let mut bytes: Vec<u8> = (0..certificate_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(certificate_hex.get(i..i + 2).unwrap_or("00"), 16).unwrap_or(0))
        .collect();
    let inside_output = bytes.len() - 40;
    bytes[inside_output] ^= 1;
    let tampered = dir.join("tampered-scenario-diff.cert");
    std::fs::write(&tampered, &bytes)?;
    let (code, out, _) = run(&["replay", &tampered.display().to_string()]);
    assert_eq!(code, 8, "{out}");
    let (code, out, _) = run(&["certificate", "status", &tampered.display().to_string()]);
    assert_eq!(
        code, 8,
        "status needs the whole certificate to verify: {out}"
    );

    // Reads select the scenario with --branch: the same command, on its
    // replay, with the branch in the envelope's coordinate.
    let branch = ["--branch", "scenario:but-for"];
    let (code, out, err) = run(&[&["tb", "--period", "FY2026-P03"][..], &branch].concat());
    assert_eq!(code, 0, "{out}\n{err}");
    let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    assert_eq!(
        line.get("coordinate")
            .and_then(|c| c.get("branch"))
            .and_then(Json::as_str),
        Some("scenario:but-for"),
        "{out}"
    );
    let scenario_rows = arr(&doc(&out), "rows").to_vec();
    let revenue = scenario_rows.iter().find(|r| text(r, "code") == "4000");
    assert_eq!(
        revenue.map(|r| text(r, "credits")),
        Some("500.00 USD"),
        "{out}"
    );
    let (_, trunk_out, _) = run(&["tb", "--period", "FY2026-P03"]);
    let trunk_line =
        json::parse(trunk_out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    assert_eq!(
        trunk_line
            .get("coordinate")
            .and_then(|c| c.get("branch"))
            .and_then(Json::as_str),
        Some("trunk")
    );
    let trunk_rows = arr(&doc(&trunk_out), "rows").to_vec();
    assert!(
        trunk_rows
            .iter()
            .filter(|r| text(r, "code") == "4000")
            .all(|r| text(r, "credits") == "0.00 USD"),
        "trunk never sees the scenario's revenue: {trunk_out}"
    );
    // A query reads the scenario's replay too, named in the statement or
    // with --branch; trunk has no revenue legs at all.
    let revenue = "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code: '4000'}), (l)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side";
    let on_scenario = format!("{revenue} AT BRANCH 'scenario:but-for'");
    for argv in [
        vec!["query", on_scenario.as_str()],
        vec!["query", revenue, "--branch", "scenario:but-for"],
    ] {
        let (code, out, err) = run(&argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
        assert_eq!(
            line.get("coordinate")
                .and_then(|c| c.get("branch"))
                .and_then(Json::as_str),
            Some("scenario:but-for"),
            "{out}"
        );
        assert_eq!(
            Json::Arr(arr(&doc(&out), "rows").to_vec()).render(),
            r#"[["USD",1,"500"]]"#,
            "{out}"
        );
    }
    let (code, out, err) = run(&["query", revenue]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(arr(&doc(&out), "rows").is_empty(), "{out}");
    for refused in [
        vec!["query", on_scenario.as_str(), "--certify"],
        vec!["query", on_scenario.as_str(), "--branch", "scenario:other"],
        vec![
            "query",
            revenue,
            "--branch",
            "scenario:but-for",
            "--certify",
        ],
    ] {
        let (code, out, _) = run(&refused);
        assert_eq!(code, 2, "{refused:?}: {out}");
    }
    let (code, out, err) = run(&[
        &["statement", "income-statement", "--for", "FY2026-P03"][..],
        &branch,
    ]
    .concat());
    assert_eq!(code, 0, "{out}\n{err}");
    for refused in [
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--branch",
            "scenario:but-for",
            "--certify",
        ][..],
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--branch",
            "scenario:but-for",
            "--as-known-at",
            "HEAD",
        ],
        &["tb", "--period", "FY2026-P03", "--branch", "close-03"],
        &[
            "post",
            "--intent",
            later.as_str(),
            "--branch",
            "scenario:but-for",
        ],
    ] {
        let (code, out, _) = run(refused);
        assert_eq!(code, 2, "{refused:?}: {out}");
    }
    let (code, out, _) = run(&["tb", "--period", "FY2026-P03", "--branch", "scenario:nope"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-162")),
        "{out}"
    );
    // A draft is read the same way; one the book does not hold is refused.
    let (code, out, _) = run(&["tb", "--period", "FY2026-P03", "--branch", "draft:close-03"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-157")),
        "{out}"
    );

    // Planted negatives: none of them records anything.
    let early = intent(
        "early.json",
        "too-early",
        "2026-03-05",
        "1000",
        "4000",
        "1.00",
    );
    let (code, out, _) = run(&["scenario", "run", "but-for", "--intent", &early]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-164")),
        "{out}"
    );
    let april = intent("april.json", "april", "2026-04-10", "1000", "4000", "1.00");
    let (code, out, _) = run(&["scenario", "run", "but-for", "--intent", &april]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (7, Some("FA-REF-010")),
        "the scenario's replay refuses a post to a Future period: {out}"
    );
    assert!(out.contains("intent #3"), "{out}");
    let (code, out, _) = run(&["scenario", "run", "nope", "--intent", &sale]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-162")),
        "{out}"
    );
    let (code, out, _) = run(&[
        "post",
        "--intent",
        &sale,
        "--scenario",
        "but-for",
        "--draft",
        "close-03",
    ]);
    assert_eq!(
        code, 2,
        "a draft and a scenario are different intent logs: {out}"
    );
    let (code, out, _) = run(&["scenario", "fork", "beyond", "--at", "999999"]);
    assert_eq!(code, 2, "a fork beyond the head: {out}");
    let unheld = "0".repeat(64);
    let (code, out, _) = run(&["scenario", "fork", "unsupported", "--evidence", &unheld]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-081")),
        "{out}"
    );
    let (code, out, _) = run(&["scenario", "show", "but-for"]);
    assert_eq!(code, 0, "{out}");
    let shown = doc(&out);
    let intents = arr(&shown, "intents");
    assert_eq!(
        intents.len(),
        2,
        "refused intents never enter the scenario: {out}"
    );
    assert_eq!(text(&intents[0], "entry"), text(&ran, "entry"));
    // Every check precedes the replay: another principal's intent, which
    // the replay would refuse for its Future period, is refused for not
    // owning the scenario, never rehearsed on it.
    let (code, out, _) = run(&[
        "scenario", "run", "but-for", "--intent", &april, "--as", "other",
    ]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (7, Some("FA-REF-011")),
        "{out}"
    );
    assert!(!out.contains("intent #"), "nothing was rehearsed: {out}");

    // Discard closes it; its history stays and its diff stays reproducible.
    let (code, out, _) = run(&["scenario", "discard", "but-for", "--reason", "superseded"]);
    assert_eq!(code, 0, "{out}");
    let other = intent(
        "other.json",
        "after-discard",
        "2026-03-21",
        "6000",
        "1000",
        "1.00",
    );
    let (code, out, _) = run(&["scenario", "run", "but-for", "--intent", &other]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-163")),
        "{out}"
    );
    // A retry of an intent recorded before the discard still returns its
    // record (FA-INV-09), never the discarded-state refusal.
    let (code, out, _) = run(&["scenario", "run", "but-for", "--intent", &sale]);
    assert_eq!(code, 0, "{out}");
    let late_retry = doc(&out);
    assert_eq!(late_retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(int(&late_retry, "ordinal"), Some(1));
    assert_eq!(text(&late_retry, "entry"), text(&ran, "entry"));
    let (code, out, _) = run(&["scenario", "list"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let all = arr(&listed, "scenarios");
    assert_eq!(all.len(), 1, "{out}");
    assert_eq!(text(&all[0], "state"), "discarded");
    assert_eq!(int(&all[0], "intents"), Some(2));
    assert_eq!(
        int(&all[0], "opened_at"),
        int(&forked, "recorded_at"),
        "opened_at is the fork's record, never the discard that changed the row: {out}"
    );
    let (code, out, _) = run(&["scenario", "diff", "but-for", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(arr(&doc(&out), "rows"), arr(&diff, "rows"));
    let (code, out, _) = run(&["replay", &format!("C:{oid}")]);
    assert_eq!(
        code, 0,
        "a discarded scenario's certificate still replays: {out}"
    );
    assert_eq!(doc(&out), certified);
    Ok(())
}

/// Each preparation of an intent seals another proposal, so an assertion over
/// one that no file keeps would support nothing, for ever: the journal takes
/// none, and the command the recorded one prints posts the entry it supports.
#[test]
fn a_manual_assertion_is_recorded_only_beside_the_plan_that_its_printed_command_commits()
-> std::io::Result<()> {
    let dir = tmp("manual-plan")?.join("Dana's books");
    std::fs::create_dir(&dir)?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Manual Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"5000","name":"Costs","type":"Expense","leaf":false,"unit":"USD"},{"code":"6000","name":"Bank fees","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P02", "--json"]);
    ok(&[
        "period",
        "close",
        "FY2026-P02",
        "--reason",
        "Scheduled",
        "--yes",
        "--json",
    ]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let intent = |name: &str, date: &str, account: &str| {
        write(
            &dir,
            name,
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{name}","description":"Uninvoiced bank charge","legs":[{{"side":"debit","account":"{account}","amount":"10.00 USD"}},{{"side":"credit","account":"1000","amount":"10.00 USD"}}]}}"#
            ),
        )
    };
    let fee = intent("fee.json", "2026-03-12", "6000");
    let april = intent("april.json", "2026-04-12", "6000");
    let summary = intent("summary.json", "2026-03-12", "5000");
    let february = write(
        &dir,
        "february.json",
        r#"{"class":"Adjusting","effective_date":"2026-02-12","idempotency_key":"february","description":"Uninvoiced bank charge","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let attest = |intent: &str, plan: Option<&str>| {
        let mut args = vec![
            "document",
            "attest",
            "manual",
            "--intent",
            intent,
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "bank fee below the bank's invoice threshold",
        ];
        args.extend(plan.into_iter().flat_map(|path| ["--plan-out", path]));
        args.push("--json");
        run(&args)
    };
    let known_at = || {
        let info = robot_line(&ok(&["book", "info", "--json"]));
        info.get("coordinate").and_then(|c| int(c, "known_at"))
    };
    let path = |name: &str| dir.join(name).display().to_string();
    let plan = path("fee.plan");
    let before = known_at();
    assert!(before.is_some());

    // No file, not a file, a file that exists, a folder that does not.
    let missing_folder = path("nowhere/fee.plan");
    for (unusable, why) in [
        (None, "nothing was recorded"),
        (Some("-"), "nothing was recorded"),
        (Some(fee.as_str()), "cannot create plan file"),
        (Some(missing_folder.as_str()), "cannot create plan file"),
    ] {
        let (code, out) = attest(&fee, unusable);
        assert_eq!(code, 2, "{unusable:?}\n{out}");
        assert!(out.contains(why), "{unusable:?}\n{out}");
        assert!(out.contains("--plan-out"), "{unusable:?}\n{out}");
    }
    // An entry the period law refuses gets no assertion either, nor one that
    // only a law after the evidence minimum refuses: without the assertion,
    // the kernel stops at the minimum and never reaches the accounts.
    let (code, out) = run(&["post", "--intent", &summary, "--json"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-080"), "{out}");
    for (refused, exit, law) in [(&april, 7, "FA-REF-010"), (&summary, 3, "FA-REF-002")] {
        let (code, out) = attest(refused, Some(&plan));
        assert_eq!(code, exit, "{refused}\n{out}");
        assert_eq!(field(&out, "refusal_id"), Some(law), "{refused}\n{out}");
    }
    // Nor does a sealed review of it.
    let review = path("summary.review");
    let sealed = doc(&ok(&[
        "post",
        "--intent",
        &summary,
        "--review-out",
        &review,
        "--json",
    ]));
    let over_review = [
        "document",
        "attest",
        "manual",
        "--review",
        &review,
        "--digest",
        text(&sealed, "review_digest"),
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "bank fee below the bank's invoice threshold",
        "--json",
    ];
    let (code, out) = run(&over_review);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-002"), "{out}");
    // An entry that needs an approval cannot get one here, where each run
    // seals another proposal: the refusal names the review that keeps one.
    let (code, out) = run(&[
        "document",
        "attest",
        "manual",
        "--intent",
        &february,
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "bank fee below the bank's invoice threshold",
        "--plan-out",
        &plan,
        "--grant",
        "post_closed",
        "--json",
    ]);
    assert_eq!(code, 7, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-012"), "{out}");
    assert!(out.contains("--review-only"), "{out}");
    assert!(!dir.join("fee.plan").exists());
    assert_eq!(known_at(), before, "a refused assertion wrote to the book");

    let (code, out) = attest(&fee, Some(&plan));
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "claim"), Some("ManualAssertion"), "{out}");
    // The same intent posted afresh is another proposal, still without
    // support: the refusal names the command with the plan.
    let (code, unsupported) = run(&["post", "--intent", &fee, "--json"]);
    assert_eq!(code, 3, "{unsupported}");
    assert_eq!(field(&unsupported, "refusal_id"), Some("FA-REF-080"));
    assert!(unsupported.contains("--plan-out"), "{unsupported}");

    // The printed command as a shell reads it, apostrophe and space included.
    let line = robot_line(&out);
    let next = arr(&line, "next_actions");
    assert_eq!(next.len(), 1, "{out}");
    let rest = text(&next[0], "command")
        .strip_prefix("fa ")
        .expect("the next command is one of fa");
    // ubs:ignore[rust.security.shell-command] — the shell's reading of this program's own printed command is what is tested
    let committed = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("\"$FA\" {rest}"))
        .env("FA", env!("CARGO_BIN_EXE_fa"))
        .env_remove("FA_BOOK")
        .output()?;
    let posted = String::from_utf8_lossy(&committed.stdout).into_owned();
    assert_eq!(committed.status.code(), Some(0), "{rest}\n{posted}");
    assert!(posted.contains(r#""event":"plan_committed""#), "{posted}");

    // An entry that a document supports gets no claim that none exists.
    let memo = write(&dir, "memo.txt", "the bank's fee notice\n");
    let added = ok(&[
        "document",
        "add",
        &memo,
        "--kind",
        "Memo",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let documented = intent("documented.json", "2026-03-13", "6000");
    let unused = path("documented.plan");
    let before = known_at();
    let (code, out) = run(&[
        "document",
        "attest",
        "manual",
        "--intent",
        &documented,
        "--evidence",
        field(&added, "oid").expect("the document's oid"),
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "bank fee below the bank's invoice threshold",
        "--plan-out",
        &unused,
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("needs no ManualAssertion"), "{out}");
    assert!(!dir.join("documented.plan").exists());
    assert_eq!(known_at(), before, "a refused assertion wrote to the book");
    Ok(())
}

include!("cli/document_claim.rs");
include!("cli/typed_dimensions.rs");
