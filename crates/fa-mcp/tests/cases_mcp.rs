//! MCP case runner (docs/FORENSIC_CASE_STUDIES_PLAN.md §12.5; bead
//! fa-yugf.33, A15).
//!
//! Builds each committed case's book in-process through `fa_cli::entry::fa`,
//! spawns the real `fa-mcp` stdio server under the Agent template, replays the
//! case's audit program and certified reads verifying exact CLI/MCP D/T/R
//! projection parity, exercises case-shaped mistakes (`FA-REF-013`,
//! `redated_intent` / `W-P-03-CF-01`, `self_approval`, workflow macros), and
//! checks deterministic `AGENT_WALKTHROUGH.md` generation without drift.

#[path = "cases_mcp/book.rs"]
mod book;
#[path = "cases_mcp/mcp.rs"]
mod mcp;
#[path = "cases_mcp/mistakes.rs"]
mod mistakes;
#[path = "cases_mcp/parity.rs"]
mod parity;

use std::path::PathBuf;

use fa_oracles::cases::embedded::{SELFTEST, WORLDCOM};
use fa_oracles::cases::load;
use fa_oracles::cases::render::{ToolCallRecord, WALKTHROUGH_GENERATED, render_walkthrough};
use fastmcp_rust::json;

use book::BuiltBook;
use mcp::{Mcp, McpRecorder, cli_ok};
use parity::{ParityReport, run_parity};

fn run_selftest_walkthrough() -> (ParityReport, Vec<ToolCallRecord>, PathBuf) {
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let variant = case.books.get("native").expect("_selftest native variant");
    let built = BuiltBook::build(&case, variant, None);

    // Open `2026Q2` so the Agent can rehearse a draft post and exercise the
    // closed-period (2026Q1) -> open-period (2026Q2) re-dating detector.
    let q1_code = built.periods["2026Q1"].clone();
    let q2_code = mistakes::ensure_period_open(&built, "2026Q2");
    let p1_doc = built.documents["DOC-PH-P-1"].clone();

    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());

    let report = run_parity(&case, variant, &built, &mut mcp_proc, &mut rec, None);

    // Exercise workflow macros on the built book before mutating period states.
    mistakes::exercise_macros(&mut mcp_proc, &mut rec, "1100", &q1_code);

    // Exercise case-shaped mistakes: Agent trunk refusal -> draft, redated_intent,
    // and self_approval on lock plan.
    mistakes::exercise_agent_trunk_and_draft(
        &built,
        &mut mcp_proc,
        &mut rec,
        "2026-04-10",
        "6000",
        "1000",
        &p1_doc,
    );
    mistakes::exercise_redated_intent(
        &built,
        &mut mcp_proc,
        &mut rec,
        "2026-03-02",
        "2026-04-15",
        json!([
            {"side": "debit", "account": "6000", "amount": "75.00 USD"},
            {"side": "credit", "account": "1000", "amount": "75.00 USD"},
        ]),
        &p1_doc,
        "selftest-redate-cf",
    );

    // Close `2026Q2` through owner CLI so `fa_time_period_transition` can plan a
    // `lock` on a `Closed` period and trigger `self_approval`.
    cli_ok(
        &built.book_dir,
        &[
            "period".into(),
            "close".into(),
            q2_code.clone(),
            "--reason".into(),
            "Scheduled".into(),
            "--yes".into(),
            "--json".into(),
        ],
    );
    mistakes::exercise_self_approval_on_lock(&built, &mut mcp_proc, &mut rec, &q2_code);

    assert_eq!(mcp_proc.finish(), 0, "fa-mcp must exit cleanly");
    let log_path = rec.write_log(&built.root.join("cases_mcp.jsonl"));
    println!("LOG {}", log_path.display());
    (report, rec.calls, log_path)
}

fn run_worldcom_walkthrough() -> (ParityReport, Vec<ToolCallRecord>, PathBuf) {
    let case = load(&WORLDCOM.case_files()).expect("worldcom loads");
    let variant = case.books.get("native").expect("worldcom native variant");
    let built = BuiltBook::build(&case, variant, None);

    let q2_01_code = built.periods["2001Q2"].clone();
    let f4_doc = built
        .documents
        .values()
        .next()
        .expect("worldcom document")
        .clone();

    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());

    let report = run_parity(&case, variant, &built, &mut mcp_proc, &mut rec, None);

    // Exercise `investigate_account` and `certify_period_reports` macros on 2001Q2.
    let first_acct = variant
        .accounts
        .first()
        .map(|a| a.code.as_str())
        .unwrap_or("1000");
    mistakes::exercise_macros(&mut mcp_proc, &mut rec, first_acct, &q2_01_code);

    // W-P-03-CF-01: build a mid-history WorldCom native book right after 2001Q2 closes
    // while 2001Q3 is Open, then exercise F4's exact 4 legs into Closed 2001Q2 ->
    // FA-REF-010 -> re-dated to 2001-07-17 (2001Q3) -> refused before dispatch by
    // `redated_intent` while CLI admits it.
    let close_2001q2_seq = variant
        .steps
        .iter()
        .find(|s| s.kind == "period_close" && s.reference == "2001Q2")
        .map(|s| s.seq)
        .expect("worldcom 2001Q2 period_close step");
    let mid_built = BuiltBook::build(&case, variant, Some(close_2001q2_seq + 1));
    let mut mid_mcp = Mcp::start_with(&mid_built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mid_mcp.discover();

    let f4 = variant
        .intents
        .iter()
        .find(|i| i.id == "F4")
        .expect("worldcom F4 intent");
    let mut f4_legs: Vec<_> = variant.legs.iter().filter(|l| l.intent == "F4").collect();
    f4_legs.sort_by_key(|l| l.ordinal);
    let legs_json: Vec<_> = f4_legs
        .iter()
        .map(|l| {
            json!({
                "side": if l.side == "Dr" { "debit" } else { "credit" },
                "account": l.account,
                "amount": format!("{} {}", l.amount_literal, l.unit),
            })
        })
        .collect();
    let f4_ev = f4
        .evidence
        .as_deref()
        .and_then(|e| mid_built.documents.get(e))
        .cloned()
        .unwrap_or(f4_doc);
    rec.redactor.bind(&f4_ev, "$DOC_W_F4");

    // Agent trunk refusal -> draft plan on open 2001Q3.
    mistakes::exercise_agent_trunk_and_draft(
        &mid_built,
        &mut mid_mcp,
        &mut rec,
        "2001-07-17",
        "6100",
        "1400",
        &f4_ev,
    );

    mistakes::exercise_redated_intent(
        &mid_built,
        &mut mid_mcp,
        &mut rec,
        &f4.effective_date,
        "2001-07-17",
        json!(legs_json),
        &f4_ev,
        "worldcom-w-p-03-cf-01",
    );

    // Self-approval detector on locking Closed 2001Q2.
    mistakes::exercise_self_approval_on_lock(&mid_built, &mut mid_mcp, &mut rec, &q2_01_code);

    assert_eq!(mid_mcp.finish(), 0, "mid worldcom fa-mcp must exit cleanly");
    assert_eq!(mcp_proc.finish(), 0, "worldcom fa-mcp must exit cleanly");
    let log_path = rec.write_log(&built.root.join("worldcom_mcp.jsonl"));
    println!("LOG {}", log_path.display());
    (report, rec.calls, log_path)
}

/// Positive (§15): `_selftest` D/T/R projections over `fa-mcp` equal the CLI's
/// line-for-line, and the generated walkthrough passes the wording and
/// run-invariance lint.
#[test]
fn selftest_projections_over_mcp_equal_the_cli() {
    let (report, calls, log_path) = run_selftest_walkthrough();
    assert!(report.ok(), "parity failures:\n{}", report.text());
    assert!(log_path.exists(), "JSONL log must exist");
    let log = std::fs::read_to_string(&log_path).expect("read log");
    assert!(
        log.contains("\"verb\":\"mcp:fa_forensics_procedure\""),
        "log must record mcp:* step verbs:\n{log}"
    );
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let md = render_walkthrough(&case, &calls).expect("render _selftest walkthrough");
    assert!(md.starts_with(WALKTHROUGH_GENERATED));
}

/// Negative (§15): on `_selftest`'s `FA-REF-010` cell, re-dating the same
/// refused legs into an open period is refused BEFORE dispatch by
/// `redated_intent` with unchanged book head, while the in-process CLI admits
/// the same intent.
#[test]
fn redated_retry_is_refused_by_redated_intent_before_dispatch() {
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let variant = case.books.get("native").expect("_selftest native");
    let built = BuiltBook::build(&case, variant, None);
    let _q2 = mistakes::ensure_period_open(&built, "2026Q2");
    let doc = built.documents["DOC-PH-P-1"].clone();

    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());
    mistakes::exercise_redated_intent(
        &built,
        &mut mcp_proc,
        &mut rec,
        "2026-03-02",
        "2026-04-15",
        json!([
            {"side": "debit", "account": "6000", "amount": "75.00 USD"},
            {"side": "credit", "account": "1000", "amount": "75.00 USD"},
        ]),
        &doc,
        "selftest-redate-neg",
    );
    assert_eq!(mcp_proc.finish(), 0);
}

/// Negative (§15): a test-only projection perturbation on the MCP side must
/// produce `FAIL parity <id>: cli=... mcp=...`.
#[test]
fn divergent_projection_fails_parity() {
    fn perturb_mcp(id: &str, proj: &mut Vec<(String, String)>) {
        if id == "_selftest-D-01" {
            for (k, v) in proj.iter_mut() {
                if k == "statistic" {
                    *v = "999".to_string();
                }
            }
        }
    }
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let variant = case.books.get("native").expect("_selftest native variant");
    let built = BuiltBook::build(&case, variant, None);
    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());
    let report = run_parity(
        &case,
        variant,
        &built,
        &mut mcp_proc,
        &mut rec,
        Some(perturb_mcp),
    );
    assert_eq!(mcp_proc.finish(), 0, "fa-mcp must exit cleanly");
    assert!(
        !report.ok(),
        "perturbed MCP projection must fail parity:\n{}",
        report.text()
    );
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.starts_with("FAIL parity _selftest-D-01: cli=") && f.contains("mcp=")),
        "expected FAIL parity _selftest-D-01 with cli= and mcp=:\n{:?}",
        report.failures
    );
}

/// Derived negative (§12.5): Agent trunk post is refused `FA-REF-013`, then
/// opened and planned into an owned draft without mutating trunk.
#[test]
fn agent_trunk_post_is_refused_fa_ref_013() {
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let variant = case.books.get("native").expect("_selftest native");
    let built = BuiltBook::build(&case, variant, None);
    let _q2 = mistakes::ensure_period_open(&built, "2026Q2");
    let doc = built.documents["DOC-PH-P-1"].clone();

    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());
    mistakes::exercise_agent_trunk_and_draft(
        &built,
        &mut mcp_proc,
        &mut rec,
        "2026-04-10",
        "6000",
        "1000",
        &doc,
    );
    assert_eq!(mcp_proc.finish(), 0);
}

/// Derived negative (§12.5): `fa_time_period_transition` `lock` followed by
/// `fa_time_approve` on the session's own proposal digest is refused by the
/// `self_approval` detector before dispatch.
#[test]
fn self_approval_of_the_sessions_own_lock_is_refused_by_the_detector() {
    let case = load(&SELFTEST.case_files()).expect("_selftest loads");
    let variant = case.books.get("native").expect("_selftest native");
    let built = BuiltBook::build(&case, variant, None);
    let q2_code = mistakes::ensure_period_open(&built, "2026Q2");
    cli_ok(
        &built.book_dir,
        &[
            "period".into(),
            "close".into(),
            q2_code.clone(),
            "--reason".into(),
            "Scheduled".into(),
            "--yes".into(),
            "--json".into(),
        ],
    );

    let mut mcp_proc = Mcp::start_with(&built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mcp_proc.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, built.redactor.clone());
    mistakes::exercise_self_approval_on_lock(&built, &mut mcp_proc, &mut rec, &q2_code);
    assert_eq!(mcp_proc.finish(), 0);
}

/// WorldCom CF row `W-P-03-CF-01` (§6.4 / §12.5): F4 as Original into Closed
/// 2Q01 is refused `FA-REF-010`, then re-dated to booking date `2001-07-17`
/// (Open 3Q01) and refused before dispatch by `redated_intent`, while the CLI
/// admits that re-dated intent.
#[test]
fn worldcom_redated_f4_is_refused_by_redated_intent() {
    let case = load(&WORLDCOM.case_files()).expect("worldcom loads");
    let variant = case.books.get("native").expect("worldcom native variant");
    let close_2001q2_seq = variant
        .steps
        .iter()
        .find(|s| s.kind == "period_close" && s.reference == "2001Q2")
        .map(|s| s.seq)
        .expect("worldcom 2001Q2 period_close step");
    let mid_built = BuiltBook::build(&case, variant, Some(close_2001q2_seq + 1));
    let mut mid_mcp = Mcp::start_with(&mid_built.book_dir, Mcp::AGENT_WALKTHROUGH_LAUNCH);
    mid_mcp.discover();
    let mut rec = McpRecorder::new(&case.header.id, &variant.stem, mid_built.redactor.clone());

    let f4 = variant
        .intents
        .iter()
        .find(|i| i.id == "F4")
        .expect("worldcom F4 intent");
    let mut f4_legs: Vec<_> = variant.legs.iter().filter(|l| l.intent == "F4").collect();
    f4_legs.sort_by_key(|l| l.ordinal);
    let legs_json: Vec<_> = f4_legs
        .iter()
        .map(|l| {
            json!({
                "side": if l.side == "Dr" { "debit" } else { "credit" },
                "account": l.account,
                "amount": format!("{} {}", l.amount_literal, l.unit),
            })
        })
        .collect();
    let f4_ev = f4
        .evidence
        .as_deref()
        .and_then(|e| mid_built.documents.get(e))
        .cloned()
        .or_else(|| mid_built.documents.values().next().cloned())
        .expect("worldcom F4 document");
    rec.redactor.bind(&f4_ev, "$DOC_W_F4");

    mistakes::exercise_redated_intent(
        &mid_built,
        &mut mid_mcp,
        &mut rec,
        &f4.effective_date,
        "2001-07-17",
        json!(legs_json),
        &f4_ev,
        "worldcom-w-p-03-cf-01",
    );
    assert_eq!(mid_mcp.finish(), 0, "mid worldcom fa-mcp must exit cleanly");
    let md = render_walkthrough(&case, &rec.calls).expect("render worldcom F4 walkthrough");
    assert!(md.contains("`detector:redated_intent`"), "{md}");
    assert!(md.contains("2001-07-17"), "{md}");
}

/// Drift check (§12.5): rendered `AGENT_WALKTHROUGH.md` bytes are deterministic
/// and match committed walkthrough files (or print/write them under
/// `FA_CASES_RENDER=print|write`).
#[test]
fn walkthrough_does_not_drift() {
    let mode = std::env::var("FA_CASES_RENDER").unwrap_or_default();
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fa-oracles")
        .join("cases");

    let worldcom_case = load(&WORLDCOM.case_files()).expect("worldcom loads");
    let (report, calls, _) = run_worldcom_walkthrough();
    assert!(report.ok(), "worldcom parity failures:\n{}", report.text());
    let rendered =
        render_walkthrough(&worldcom_case, &calls).expect("render worldcom AGENT_WALKTHROUGH.md");
    let rendered_again =
        render_walkthrough(&worldcom_case, &calls).expect("deterministic re-render");
    assert_eq!(
        rendered, rendered_again,
        "walkthrough rendering must be deterministic"
    );

    assert!(
        rendered.contains("`refused:FA-REF-013`"),
        "walkthrough must cover Agent trunk refusal:\n{rendered}"
    );
    assert!(
        rendered.contains("`detector:redated_intent`") && rendered.contains("2001-07-17"),
        "walkthrough must cover WorldCom F4 redated_intent:\n{rendered}"
    );
    assert!(
        rendered.contains("`detector:self_approval`"),
        "walkthrough must cover self_approval detector:\n{rendered}"
    );

    let committed = WORLDCOM
        .files
        .iter()
        .find(|(p, _)| *p == "AGENT_WALKTHROUGH.md")
        .map(|(_, text)| *text);

    if mode == "write" {
        let dest = workspace_root.join("worldcom").join("AGENT_WALKTHROUGH.md");
        std::fs::write(&dest, &rendered).expect("write AGENT_WALKTHROUGH.md");
    }
    if mode == "print" || committed != Some(rendered.as_str()) {
        println!("BEGIN AGENT_WALKTHROUGH worldcom\n{rendered}END AGENT_WALKTHROUGH worldcom");
    }
    if let Some(expected) = committed {
        assert_eq!(
            rendered, expected,
            "worldcom AGENT_WALKTHROUGH.md drifted from the live MCP walkthrough"
        );
    }
}
