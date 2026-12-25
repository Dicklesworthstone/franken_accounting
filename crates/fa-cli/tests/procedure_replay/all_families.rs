//! Exhaustive 25-family certificate lifecycle check (bead `fa-oimc`).
//!
//! For every `ReportArtifactFamily` variant:
//!   certify -> retain -> `fa replay` byte-identical -> `fa certificate status` Current
//!   -> later backdated entry/change -> `fa certificate status` SupersededBy/Changed
//!   while `fa replay` still reproduces the exact original canonical output bytes.
//! Also exercises >16 KiB chunked certificate retention and `fa-verify` envelope
//! portability classification + live offline bundle verification.

use std::collections::BTreeSet;
use std::path::Path;

use asupersync::Budget;
use asupersync::fs::UnixVfs;
use asupersync::runtime::RuntimeBuilder;
use fa::{
    AsyncBook, BookKeys, Capability, Entropy, EquityRollForwardCertificate,
    EquityRollForwardDiffRequest, ReportArtifact, ReportArtifactExpectation, ReportArtifactFamily,
};
use fa_cli::json::{Json, obj, s};
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

use super::{call, data, hex, ok, post, temp, text};

fn unhex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2), "odd hex length: {value}");
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn event_data<'a>(events: &'a [Json], name: &str) -> &'a Json {
    events
        .iter()
        .find(|ev| ev.get("event").and_then(Json::as_str) == Some(name))
        .expect("expected named event in CLI output")
        .get("data")
        .unwrap()
}

fn extract_expectation(metadata: &Json) -> Option<String> {
    let replay_cmd = metadata.get("replay_command").and_then(Json::as_str)?;
    let (_, after) = replay_cmd.split_once(" --expect '")?;
    let (json_text, _) = after.split_once("' ")?;
    Some(json_text.to_string())
}

fn family_index(family: ReportArtifactFamily) -> usize {
    // Exhaustive match over EVERY `ReportArtifactFamily` variant so adding a
    // new family fails compilation until it is covered by this test.
    match family {
        ReportArtifactFamily::Native => 0,
        ReportArtifactFamily::Summary => 1,
        ReportArtifactFamily::EffectiveDateAging => 2,
        ReportArtifactFamily::Lots => 3,
        ReportArtifactFamily::DueDateAging => 4,
        ReportArtifactFamily::RollForward => 5,
        ReportArtifactFamily::EquityRollForward => 6,
        ReportArtifactFamily::EquityRollForwardDiff => 7,
        ReportArtifactFamily::ExternalFeed => 8,
        ReportArtifactFamily::NativeSubledger => 9,
        ReportArtifactFamily::CashFlow => 10,
        ReportArtifactFamily::IndirectCashFlow => 11,
        ReportArtifactFamily::AgingReconciliation => 12,
        ReportArtifactFamily::DueDateAgingReconciliation => 13,
        ReportArtifactFamily::Procedure => 14,
        ReportArtifactFamily::StatementDiff => 15,
        ReportArtifactFamily::StatementTrace => 16,
        ReportArtifactFamily::AgingPortfolio => 17,
        ReportArtifactFamily::SplitCashFlow => 18,
        ReportArtifactFamily::PolicyCashFlow => 19,
        ReportArtifactFamily::ScenarioDiff => 20,
        ReportArtifactFamily::DraftDiff => 21,
        ReportArtifactFamily::CloseRunRehearsal => 22,
        ReportArtifactFamily::Query => 23,
        ReportArtifactFamily::AccessLog => 24,
    }
}

struct RecordedFamily {
    family: ReportArtifactFamily,
    locator: String,
    expected_output: Vec<u8>,
    expect_json: Option<String>,
    byte_len: usize,
    expect_superseded_on_backdate: bool,
}

#[allow(clippy::too_many_arguments)]
fn verify_and_record(
    book: &Path,
    dir: &Path,
    expected_family: ReportArtifactFamily,
    metadata: &Json,
    expect_override: Option<String>,
    expect_superseded_on_backdate: bool,
    seen: &mut BTreeSet<usize>,
    records: &mut Vec<RecordedFamily>,
) -> Vec<u8> {
    let oid = text(metadata, "oid").to_string();
    let bytes = unhex(text(metadata, "bytes"));
    let artifact = ReportArtifact::decode(&bytes).expect("decode certified report artifact");
    assert_eq!(
        artifact.family(),
        expected_family,
        "decoded family mismatch for {}",
        expected_family.name()
    );
    assert_eq!(
        hex(artifact.digest()),
        oid,
        "digest mismatch for {}",
        expected_family.name()
    );

    // Every family must be explicitly classified in standalone `fa-verify`.
    let spec = fa_verify::report::certificate_family_portability(expected_family.name())
        .expect("family must be registered in fa-verify portability roster");
    assert_eq!(spec.family, expected_family.name());

    let locator = format!("C:{oid}");
    let expect_json = expect_override.or_else(|| extract_expectation(metadata));

    // Replay byte-identical output through the real `fa` binary.
    let out_file = dir.join(format!("replay-before-{}.out", expected_family.name()));
    let out_str = out_file.to_str().unwrap();
    let mut replay_args = vec!["replay", locator.as_str(), "--output", out_str];
    if let Some(exp) = expect_json.as_deref() {
        replay_args.extend(["--expect", exp]);
    }
    let _ = ok(book, &replay_args);
    let replayed_bytes = std::fs::read(&out_file).unwrap();
    assert_eq!(
        replayed_bytes,
        artifact.output(),
        "{}: initial replay output bytes differ from certificate",
        expected_family.name()
    );

    // Freshness status must be `Current` immediately after retention.
    let mut status_args = vec!["certificate", "status", locator.as_str()];
    if let Some(exp) = expect_json.as_deref() {
        status_args.extend(["--expect", exp]);
    }
    let status_events = ok(book, &status_args);
    let status_data = event_data(&status_events, "certificate_status");
    assert_eq!(
        text(status_data, "status"),
        "Current",
        "{}: expected Current immediately after retention",
        expected_family.name()
    );

    let idx = family_index(expected_family);
    assert!(
        seen.insert(idx),
        "duplicate family recorded: {}",
        expected_family.name()
    );
    records.push(RecordedFamily {
        family: expected_family,
        locator,
        expected_output: artifact.output().to_vec(),
        expect_json,
        byte_len: bytes.len(),
        expect_superseded_on_backdate,
    });
    bytes
}

pub(super) fn run() {
    let dir = temp();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "All 25 Families"]);

    // Build a chart with a heading + 66 extra leaves so retained certificates
    // naturally cross the 16,384-byte chunked-storage boundary.
    let mut accounts = vec![
        r#"{"code":"10","name":"Cash Group","type":"Asset","unit":"USD","leaf":false}"#
            .to_string(),
        r#"{"code":"1000","name":"Operating Cash","type":"Asset","unit":"USD","parent":"10","roles":["cash"]}"#.to_string(),
        r#"{"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"USD","roles":["receivable"]}"#.to_string(),
        r#"{"code":"1210","name":"External AR Control","type":"Asset","unit":"USD"}"#.to_string(),
        // Lots hold their quantities and their cost on one account.
        r#"{"code":"1300","name":"Inventory Lots","type":"Asset","unit":"any"}"#.to_string(),
        r#"{"code":"1399","name":"Inventory quantities","type":"Equity","unit":"SHARE"}"#
            .to_string(),
        r#"{"code":"2000","name":"Accounts Payable","type":"Liability","unit":"USD"}"#.to_string(),
        r#"{"code":"3000","name":"Common Stock","type":"Equity","unit":"USD"}"#.to_string(),
        r#"{"code":"3100","name":"Retained Earnings","type":"Equity","unit":"USD"}"#.to_string(),
        r#"{"code":"4000","name":"Product Revenue","type":"Revenue","unit":"USD"}"#.to_string(),
        r#"{"code":"5000","name":"Operating Expense","type":"Expense","unit":"USD"}"#.to_string(),
    ];
    for i in 0..66u32 {
        let code = 7000 + i;
        accounts.push(format!(
            r#"{{"code":"{code}","name":"Department Cost Center {i:02} Extended Account Description","type":"Expense","unit":"USD"}}"#
        ));
    }
    let chart_path = dir.join("chart.json");
    std::fs::write(
        &chart_path,
        format!(r#"{{"accounts":[{}]}}"#, accounts.join(",")),
    )
    .unwrap();
    ok(&book, &["chart", "import", chart_path.to_str().unwrap()]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);

    let cust = dir.join("cust.json");
    std::fs::write(
        &cust,
        r#"{"code":"CUST-1","kind":"Customer","name":"Customer One"}"#,
    )
    .unwrap();
    ok(&book, &["party", "add", cust.to_str().unwrap()]);
    ok(&book, &["dimension", "require", "party", "1200"]);
    ok(
        &book,
        &[
            "subledger",
            "add",
            "AR",
            "--control",
            "1200",
            "--kind",
            "receivables",
            "--name",
            "Trade AR",
        ],
    );

    let doc_path = dir.join("source.txt");
    std::fs::write(&doc_path, "Source evidence for all 25 certificate families").unwrap();
    let doc_ev = ok(
        &book,
        &[
            "document",
            "add",
            doc_path.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&doc_ev[0]), "oid").to_string();
    // A purchase of shares: the quantity and its cost, one lot.
    let buy = |key: &str, date: u8, shares: u8, cost: &str| {
        let intent = dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-01-{date:02}","legs":[{{"side":"debit","account":"1300","amount":"{shares}.000000 SHARE"}},{{"side":"credit","account":"1399","amount":"{shares}.000000 SHARE"}},{{"side":"debit","account":"1300","amount":"{cost}"}},{{"side":"credit","account":"1000","amount":"{cost}"}}]}}"#
            ),
        )
        .unwrap();
        ok(
            &book,
            &[
                "post",
                "--intent",
                intent.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
    };

    // Record baseline January postings across equity, cash, revenue, AR,
    // external control, inventory, expense, and enough entries for >16 KiB certs.
    post(
        &book,
        &dir,
        &evidence,
        "cap-1",
        2,
        "3000",
        "1000",
        "500.00 USD",
    );
    let head = || {
        let info = ok(&book, &["book", "info"]);
        match info[0].get("coordinate").and_then(|c| c.get("known_at")) {
            Some(Json::Int(sequence)) => sequence.to_string(),
            other => panic!("head sequence: {other:?}"),
        }
    };
    let before_diff_seq = head();
    let eq_before_path = dir.join("eq-before.cert");
    let eq_before_ev = ok(
        &book,
        &[
            "statement",
            "equity-roll-forward",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--unit",
            "USD",
            "--label",
            "jan-equity",
            "--certificate-out",
            eq_before_path.to_str().unwrap(),
        ],
    );
    let eq_before_bytes = unhex(text(
        event_data(&eq_before_ev, "report_certificate"),
        "bytes",
    ));

    // Post AR invoice (with party + due date), cash sale, expense, inventory,
    // external control, and 12 additional cash sales so certificates exceed 16 KiB.
    ok(
        &book,
        &[
            "invoice",
            "--party",
            "CUST-1",
            "--number",
            "INV-ALL-1",
            "--date",
            "2026-01-05",
            "--due-date",
            "2026-01-20",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            "amount=\"200.00 USD\"",
            "--evidence",
            &evidence,
        ],
    );
    buy("inv-1300", 6, 8, "80.00 USD");
    post(
        &book,
        &dir,
        &evidence,
        "ext-1210",
        7,
        "4000",
        "1210",
        "60.00 USD",
    );
    post(
        &book,
        &dir,
        &evidence,
        "exp-5000",
        8,
        "1000",
        "5000",
        "25.00 USD",
    );
    for i in 1..=12u8 {
        post(
            &book,
            &dir,
            &evidence,
            &format!("sale-{i:02}"),
            8 + (i % 10),
            "4000",
            "1000",
            "10.00 USD",
        );
    }

    let source_head = head();

    // Set up draft, scenario, and close-run for rehearsal families.
    ok(&book, &["draft", "new", "draft-all", "--as", "prep"]);
    let draft_intent = dir.join("draft-intent.json");
    std::fs::write(
        &draft_intent,
        format!(
            r#"{{"class":"Original","effective_date":"2026-01-25","description":"Draft entry","idempotency_key":"draft-e1","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"5.00 USD"}},{{"side":"credit","account":"4000","amount":"5.00 USD"}}]}}"#
        ),
    )
    .unwrap();
    ok(
        &book,
        &[
            "draft",
            "plan",
            "draft-all",
            "--intent",
            draft_intent.to_str().unwrap(),
            "--as",
            "prep",
        ],
    );

    ok(&book, &["scenario", "fork", "scen-all", "--as", "prep"]);
    let scen_intent = dir.join("scen-intent.json");
    std::fs::write(
        &scen_intent,
        r#"{"effective_date":"2026-01-26","idempotency_key":"scen-e1","legs":[{"side":"debit","account":"1000","amount":"7.00 USD"},{"side":"credit","account":"4000","amount":"7.00 USD"}]}"#,
    )
    .unwrap();
    ok(
        &book,
        &[
            "scenario",
            "run",
            "scen-all",
            "--intent",
            scen_intent.to_str().unwrap(),
            "--evidence",
            &evidence,
            "--as",
            "prep",
        ],
    );

    let close_tasks = dir.join("close-tasks.json");
    std::fs::write(
        &close_tasks,
        r#"[{"id":"close-jan","depends_on":[],"transition":"close"}]"#,
    )
    .unwrap();
    ok(
        &book,
        &[
            "close",
            "start",
            "--run",
            "close-all",
            "--period",
            "FY2026-P01",
            "--tasks",
            close_tasks.to_str().unwrap(),
            "--as",
            "controller",
        ],
    );

    let mut seen = BTreeSet::new();
    let mut records = Vec::new();

    // 1. Native
    let native_ev = ok(
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P01",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    let native_meta = event_data(&native_ev, "report_certificate");
    let native_oid = text(native_meta, "oid").to_string();
    let native_bytes = verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::Native,
        native_meta,
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 2. Summary (>16 KiB chunked certificate check!)
    let summary_ev = ok(
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P01",
            "--summary",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    let summary_bytes = verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::Summary,
        event_data(&summary_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );
    assert!(
        summary_bytes.len() > 16_384 || native_bytes.len() > 16_384,
        "expected >16 KiB chunked certificate retention (native={}, summary={})",
        native_bytes.len(),
        summary_bytes.len()
    );

    // 3. RollForward
    let rf_ev = ok(
        &book,
        &[
            "gl",
            "roll-forward",
            "--account",
            "1000",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::RollForward,
        event_data(&rf_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 4. EffectiveDateAging
    let aging_ev = ok(
        &book,
        &[
            "gl",
            "aging",
            "--account",
            "1200",
            "--as-of",
            "2026-01-31",
            "--bucket",
            "0,30,60",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::EffectiveDateAging,
        event_data(&aging_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 5. DueDateAging
    let dda_ev = ok(
        &book,
        &[
            "gl",
            "aging",
            "--basis",
            "due-date",
            "--account",
            "1200",
            "--as-of",
            "2026-01-31",
            "--bucket",
            "0,30,60",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::DueDateAging,
        event_data(&dda_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 6. AgingReconciliation
    let ar_ev = ok(
        &book,
        &[
            "gl",
            "aging",
            "--reconcile",
            "--account",
            "1200",
            "--as-of",
            "2026-01-31",
            "--bucket",
            "0,30,60",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::AgingReconciliation,
        event_data(&ar_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 7. DueDateAgingReconciliation
    let ddar_ev = ok(
        &book,
        &[
            "gl",
            "aging",
            "--basis",
            "due-date",
            "--reconcile",
            "--account",
            "1200",
            "--as-of",
            "2026-01-31",
            "--bucket",
            "0,30,60",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::DueDateAgingReconciliation,
        event_data(&ddar_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 8. AgingPortfolio
    let ap_ev = ok(
        &book,
        &[
            "gl",
            "aging",
            "--reconcile",
            "--account",
            "1000,1200",
            "--as-of",
            "2026-01-31",
            "--bucket",
            "0,30,60",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::AgingPortfolio,
        event_data(&ap_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 9. Lots
    let lots_ev = ok(
        &book,
        &[
            "gl",
            "lots",
            "--account",
            "1300",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::Lots,
        event_data(&lots_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 10. EquityRollForward
    let eq_after_ev = ok(
        &book,
        &[
            "statement",
            "equity-roll-forward",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--unit",
            "USD",
            "--label",
            "jan-equity",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    let eq_after_bytes = verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::EquityRollForward,
        event_data(&eq_after_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 11. EquityRollForwardDiff (certified from the two retained v2 equity certificates)
    let (eq_diff_meta, eq_diff_expect) = {
        let eq_before_cert = EquityRollForwardCertificate::decode(&eq_before_bytes).unwrap();
        let eq_after_cert = EquityRollForwardCertificate::decode(&eq_after_bytes).unwrap();
        let eq_diff_req = EquityRollForwardDiffRequest {
            before: eq_before_cert.request().clone(),
            after: eq_after_cert.known_at(),
        };
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(UnixVfs::new);
        let mut abook = runtime
            .block_on(AsyncBook::open_with_vfs(
                &cx,
                vfs,
                &book,
                keys,
                Entropy::production(),
            ))
            .unwrap();
        let principal = VId(71);
        let cap = Capability::embedded(principal, &["read", "produce"]).unwrap();
        let certified = abook
            .compare_equity_roll_forward_certificates(
                &cx,
                principal,
                &cap,
                &eq_before_cert,
                &eq_after_cert,
                &eq_diff_req,
            )
            .unwrap()
            .unwrap();
        let bytes = certified.certificate.canonical_bytes().unwrap();
        let oid = hex(certified.certificate.digest());
        runtime
            .block_on(abook.retain_report_artifact_for(
                &cx,
                principal,
                &cap,
                &bytes,
                Some(certified.certificate.digest()),
                ReportArtifactExpectation::EquityRollForwardDiff(&eq_diff_req),
            ))
            .unwrap()
            .unwrap();
        let expect_json = format!(
            r#"{{"kind":"equity-roll-forward-diff","units":["USD"],"label":"jan-equity","from":"2026-01-01","through":"2026-01-31","known_at":{},"after_known_at":{},"issuance_accounts":[],"distribution_accounts":[]}}"#,
            eq_before_cert.known_at().0,
            eq_after_cert.known_at().0
        );
        let synthetic_meta = obj(vec![("oid", s(oid)), ("bytes", s(hex(&bytes)))]);
        (synthetic_meta, expect_json)
    };
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::EquityRollForwardDiff,
        &eq_diff_meta,
        Some(eq_diff_expect),
        true,
        &mut seen,
        &mut records,
    );

    // 12. ExternalFeed
    let ext_ev = ok(
        &book,
        &[
            "subledger",
            "reconcile-feed",
            "billing",
            "--control",
            "1210",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::ExternalFeed,
        event_data(&ext_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 13. NativeSubledger
    let ns_ev = ok(
        &book,
        &[
            "subledger",
            "verify",
            "AR",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::NativeSubledger,
        event_data(&ns_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // Build cash-flow policies from the actual cash lines at `source_head`.
    let dollar_lines = |account: &str| -> Vec<Json> {
        let detail = ok(
            &book,
            &[
                "gl",
                "detail",
                "--account",
                account,
                "--from",
                "2026-01-01",
                "--to",
                "2026-01-31",
                "--as-known-at",
                &source_head,
            ],
        );
        event_data(&detail, "general_ledger")
            .get("lines")
            .and_then(Json::as_arr)
            .unwrap()
            .iter()
            .filter(|line| text(line, "unit") == "USD")
            .cloned()
            .collect()
    };
    let gl_lines = dollar_lines("1000");
    // The owners' 500.00 is financing; everything else is operating.
    let activity = |line: &Json| {
        s(if text(line, "debits") == "500.00 USD" {
            "financing"
        } else {
            "operating"
        })
    };
    let assignments: Vec<Json> = gl_lines
        .iter()
        .map(|line| {
            obj(vec![
                ("entry_digest", line.get("entry_digest").unwrap().clone()),
                ("leg_index", line.get("leg_index").unwrap().clone()),
                ("activity", activity(line)),
            ])
        })
        .collect();
    // Net income 355.00, less the growth of receivables and inventory (200.00,
    // 60.00 and 80.00), is the 15.00 the operating cash lines add up to.
    let adjustments: Vec<Json> = ["1200", "1210", "1300"]
        .into_iter()
        .flat_map(dollar_lines)
        .map(|line| {
            obj(vec![
                ("entry_digest", line.get("entry_digest").unwrap().clone()),
                ("leg_index", line.get("leg_index").unwrap().clone()),
                ("category", s("working_capital")),
                ("sign", s("credit_minus_debit")),
                ("reason", s("Growth of a balance that is not cash")),
            ])
        })
        .collect();
    let splits: Vec<Json> = gl_lines
        .iter()
        .map(|line| {
            let debit = line
                .get("debits")
                .and_then(Json::as_str)
                .unwrap_or("0.00 USD");
            let credit = line
                .get("credits")
                .and_then(Json::as_str)
                .unwrap_or("0.00 USD");
            let amt = if !debit.starts_with("0.00") {
                debit
            } else {
                credit
            };
            obj(vec![
                ("entry_digest", line.get("entry_digest").unwrap().clone()),
                ("leg_index", line.get("leg_index").unwrap().clone()),
                ("reason", s("Whole leg")),
                (
                    "portions",
                    Json::Arr(vec![obj(vec![
                        ("activity", activity(line)),
                        ("amount", s(amt)),
                    ])]),
                ),
            ])
        })
        .collect();

    // 14. CashFlow (direct)
    let cf_policy = dir.join("cf-direct.json");
    std::fs::write(
        &cf_policy,
        obj(vec![
            ("name", s("cf-direct")),
            ("cash_accounts", Json::Arr(vec![s("1000")])),
            ("assignments", Json::Arr(assignments.clone())),
        ])
        .render(),
    )
    .unwrap();
    let cf_ev = ok(
        &book,
        &[
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--policy",
            cf_policy.to_str().unwrap(),
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::CashFlow,
        event_data(&cf_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 15. IndirectCashFlow
    let icf_policy = dir.join("cf-indirect.json");
    std::fs::write(
        &icf_policy,
        obj(vec![
            ("name", s("cf-indirect")),
            ("cash_policy", s("cf-direct")),
            ("cash_accounts", Json::Arr(vec![s("1000")])),
            ("assignments", Json::Arr(assignments)),
            ("adjustments", Json::Arr(adjustments)),
        ])
        .render(),
    )
    .unwrap();
    let icf_ev = ok(
        &book,
        &[
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--indirect",
            // The opening period lies on January 1 as well.
            "--income-period",
            "FY2026-OPEN,FY2026-P01",
            "--policy",
            icf_policy.to_str().unwrap(),
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::IndirectCashFlow,
        event_data(&icf_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 16. SplitCashFlow
    let scf_policy = dir.join("cf-split.json");
    std::fs::write(
        &scf_policy,
        obj(vec![
            ("name", s("cf-split")),
            ("cash_accounts", Json::Arr(vec![s("1000")])),
            ("splits", Json::Arr(splits)),
        ])
        .render(),
    )
    .unwrap();
    let scf_ev = ok(
        &book,
        &[
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--policy",
            scf_policy.to_str().unwrap(),
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::SplitCashFlow,
        event_data(&scf_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 17. PolicyCashFlow
    let pcf_policy = dir.join("cf-rules.json");
    std::fs::write(
        &pcf_policy,
        obj(vec![
            ("name", s("cf-rules")),
            (
                "account_rules",
                Json::Arr(vec![
                    obj(vec![("account", s("3000")), ("activity", s("financing"))]),
                    obj(vec![("account", s("4000")), ("activity", s("operating"))]),
                    obj(vec![("account", s("5000")), ("activity", s("operating"))]),
                    obj(vec![("account", s("1300")), ("activity", s("investing"))]),
                ]),
            ),
        ])
        .render(),
    )
    .unwrap();
    let pcf_ev = ok(
        &book,
        &[
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--as-known-at",
            &source_head,
            "--policy",
            pcf_policy.to_str().unwrap(),
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::PolicyCashFlow,
        event_data(&pcf_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 18. Procedure, over the head: its population counts every journal entry,
    // so a run over `source_head` has Changed since the draft was opened.
    let proc_ev = ok(
        &book,
        &["procedure", "run", "benford.first_digit", "--certify"],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::Procedure,
        event_data(&proc_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 19. StatementDiff
    let sdiff_ev = ok(
        &book,
        &[
            "statement",
            "diff",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P01",
            "--before",
            &before_diff_seq,
            "--after",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::StatementDiff,
        event_data(&sdiff_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 20. StatementTrace
    let strace_ev = ok(
        &book,
        &[
            "statement",
            "trace",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P01",
            "--before",
            &before_diff_seq,
            "--after",
            &source_head,
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::StatementTrace,
        event_data(&strace_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 21. ScenarioDiff
    let scen_cert_path = dir.join("scen-diff.cert");
    let scen_ev = ok(
        &book,
        &[
            "scenario",
            "diff",
            "scen-all",
            "--period",
            "FY2026-P01",
            "--certificate-out",
            scen_cert_path.to_str().unwrap(),
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::ScenarioDiff,
        event_data(&scen_ev, "report_certificate"),
        None,
        false,
        &mut seen,
        &mut records,
    );

    // 22. DraftDiff
    let draft_ev = ok(
        &book,
        &[
            "close",
            "dry-run",
            "--period",
            "FY2026-P01",
            "--draft",
            "draft-all",
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::DraftDiff,
        event_data(&draft_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 23. CloseRunRehearsal
    let close_ev = ok(
        &book,
        &["close", "dry-run", "--run", "close-all", "--certify"],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::CloseRunRehearsal,
        event_data(&close_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 24. Query
    let query_ev = ok(
        &book,
        &[
            "query",
            "MATCH (e:Entry) FOR PERIOD 'FY2026-P01' RETURN COUNT(*) AS entries",
            "--certify",
        ],
    );
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::Query,
        event_data(&query_ev, "report_certificate"),
        None,
        true,
        &mut seen,
        &mut records,
    );

    // 25. AccessLog
    let alog_ev = ok(&book, &["access", "log", "--certify"]);
    verify_and_record(
        &book,
        &dir,
        ReportArtifactFamily::AccessLog,
        event_data(&alog_ev, "report_certificate"),
        None,
        false,
        &mut seen,
        &mut records,
    );

    assert_eq!(
        seen.len(),
        25,
        "every ReportArtifactFamily variant must be certified, retained, replayed, and status-checked"
    );

    // Verify standalone offline bundle round-trip on the retained Native certificate.
    let cp_ev = ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let cp_oid = text(data(&cp_ev[0]), "oid");
    let signed_cp = ok(&book, &["proof", "signed-checkpoint", "--state", cp_oid]);
    let trusted_key: [u8; 32] = unhex(text(data(&signed_cp[0]), "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let bundle_path = dir.join("native-all.fab");
    let receipt_path = dir.join("native-all.receipt");
    ok(
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &format!("C:{native_oid}"),
            "--out",
            bundle_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ],
    );
    let native_cert = fa::ReportCertificate::decode(&native_bytes).unwrap();
    let verified_bundle = fa_verify::report::verify_report_expected(
        &std::fs::read(&bundle_path).unwrap(),
        &[trusted_key],
        None,
        Some(&std::fs::read(&receipt_path).unwrap()),
        Some(&native_cert.digest),
    )
    .expect("offline fa-verify must verify produced report bundle");
    assert_eq!(verified_bundle.output, native_cert.output);

    // Now post backdated January entries touching cash, revenue, AR (with party),
    // external control, inventory, and equity, plus append to `scen-all`, so
    // retained certificates transition to SupersededBy/Changed while STILL
    // replaying their exact original canonical output bytes.
    let backdated_cash = post(
        &book,
        &dir,
        &evidence,
        "backdate-cash",
        15,
        "4000",
        "1000",
        "33.00 USD",
    );
    post(
        &book,
        &dir,
        &evidence,
        "backdate-eq",
        15,
        "3000",
        "1000",
        "15.00 USD",
    );
    buy("backdate-inv", 15, 1, "12.00 USD");
    post(
        &book,
        &dir,
        &evidence,
        "backdate-ext",
        15,
        "4000",
        "1210",
        "11.00 USD",
    );
    ok(
        &book,
        &[
            "invoice",
            "--party",
            "CUST-1",
            "--number",
            "INV-ALL-2",
            "--date",
            "2026-01-16",
            "--due-date",
            "2026-01-28",
            "--receivable",
            "1200",
            "--revenue",
            "4000",
            "--line",
            "amount=\"45.00 USD\"",
            "--evidence",
            &evidence,
        ],
    );
    let scen_intent2 = dir.join("scen-intent-2.json");
    std::fs::write(
        &scen_intent2,
        r#"{"effective_date":"2026-01-27","idempotency_key":"scen-e2","legs":[{"side":"debit","account":"1000","amount":"9.00 USD"},{"side":"credit","account":"4000","amount":"9.00 USD"}]}"#,
    )
    .unwrap();
    ok(
        &book,
        &[
            "scenario",
            "run",
            "scen-all",
            "--intent",
            scen_intent2.to_str().unwrap(),
            "--evidence",
            &evidence,
            "--as",
            "prep",
        ],
    );

    let backdated_cash_hex = format!("{:032x}", backdated_cash.0);
    for rec in &records {
        // Every single family still replays byte-for-byte after the later commits.
        let out_after = dir.join(format!("replay-after-{}.out", rec.family.name()));
        let out_str = out_after.to_str().unwrap();
        let mut replay_args = vec!["replay", rec.locator.as_str(), "--output", out_str];
        if let Some(exp) = rec.expect_json.as_deref() {
            replay_args.extend(["--expect", exp]);
        }
        let (exit, stdout, _) = call(&book, &replay_args, None);
        assert_eq!(
            exit,
            0,
            "after-backdate replay {}: {stdout}",
            rec.family.name()
        );
        assert_eq!(
            std::fs::read(&out_after).unwrap(),
            rec.expected_output,
            "{}: after-backdate replay drifted from original output bytes",
            rec.family.name()
        );

        let mut status_args = vec!["certificate", "status", rec.locator.as_str()];
        if let Some(exp) = rec.expect_json.as_deref() {
            status_args.extend(["--expect", exp]);
        }
        let status_events = ok(&book, &status_args);
        let status_data = event_data(&status_events, "certificate_status");
        let status_label = text(status_data, "status");
        eprintln!(
            "fa-oimc family={} oid={} bytes={} replay=exact status_after={}",
            rec.family.name(),
            rec.locator,
            rec.byte_len,
            status_label
        );

        if rec.family == ReportArtifactFamily::AccessLog {
            assert_eq!(
                status_label, "Current",
                "access-log unchanged without new external reads"
            );
        } else if rec.family == ReportArtifactFamily::ScenarioDiff {
            assert_eq!(
                status_label, "SupersededBy",
                "scenario-diff must be superseded after appending a new scenario intent"
            );
        } else if rec.expect_superseded_on_backdate {
            assert!(
                matches!(status_label, "SupersededBy" | "Changed"),
                "{}: expected SupersededBy or Changed after backdated January postings, got {status_label}",
                rec.family.name()
            );
            if status_label == "SupersededBy" {
                let later = status_data
                    .get("later_entries")
                    .and_then(Json::as_arr)
                    .unwrap();
                assert!(
                    !later.is_empty(),
                    "{}: SupersededBy must name at least one later entry",
                    rec.family.name()
                );
                if rec.family == ReportArtifactFamily::Native {
                    assert!(
                        later
                            .iter()
                            .any(|v| v.as_str() == Some(backdated_cash_hex.as_str())),
                        "native SupersededBy must cite backdated cash entry {backdated_cash_hex}: {later:?}"
                    );
                }
            }
        }
    }
}
