//! Case-shaped mistakes, detector checks, and workflow macros over `fa-mcp`
//! (docs/FORENSIC_CASE_STUDIES_PLAN.md §12.5; bead fa-yugf.33, A15).
//!
//! Exercises:
//! 1. Agent trunk post refused `FA-REF-013` -> planned into an owned draft via
//!    `fa_draft_manage` + `fa_post_post` with `draft`.
//! 2. Closed-period `Original` refused `FA-REF-010`, then re-dated retry with
//!    the same legs refused BEFORE dispatch by `fa-mcp`'s `redated_intent`
//!    detector (book head unchanged), while the in-process CLI admits that
//!    re-dated intent (CF row `W-P-03-CF-01`).
//! 3. `self_approval` detector on `fa_time_period_transition` `lock` +
//!    `fa_time_approve` of its own proposal digest.
//! 4. Workflow macros `fa_macro_investigate_account` and
//!    `fa_macro_certify_period_reports`.

use fa_oracles::json::Json;
use fastmcp_rust::{JsonValue, json};

use super::book::BuiltBook;
use super::mcp::{Mcp, McpRecorder, book_info_data, cli_book, cli_ok, head, structured_error};

/// Ensure `period_label` is `Open` on `built` (opening it via owner CLI if
/// still `Future`) and return its native period code.
pub fn ensure_period_open(built: &BuiltBook, period_label: &str) -> String {
    let code = built.periods[period_label].clone();
    let (_, _, obs) = cli_book(
        &built.book_dir,
        &["period".into(), "list".into(), "--json".into()],
    );
    let state = obs
        .iter()
        .find(|o| o.event == "periods")
        .and_then(|o| o.field("periods"))
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .find(|p| p.get("code").and_then(Json::as_str) == Some(code.as_str()))
        .and_then(|p| p.get("state").and_then(Json::as_str));
    if state == Some("Future") {
        cli_ok(
            &built.book_dir,
            &[
                "period".into(),
                "open".into(),
                code.clone(),
                "--json".into(),
            ],
        );
    }
    code
}

/// Exercise Agent trunk post refusal (`FA-REF-013`) followed by opening a draft
/// and planning into it without touching trunk.
pub fn exercise_agent_trunk_and_draft(
    built: &BuiltBook,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    open_date: &str,
    debit_account: &str,
    credit_account: &str,
    evidence_oid: &str,
) {
    let intent = json!({
        "class": "Original",
        "effective_date": open_date,
        "description": "Agent walkthrough trunk-vs-draft check",
        "idempotency_key": "mcp-walkthrough-agent-draft",
        "legs": [
            {"side": "debit", "account": debit_account, "amount": "25.00 USD"},
            {"side": "credit", "account": credit_account, "amount": "25.00 USD"},
        ],
    });
    let before = book_info_data(&built.book_dir);
    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "agent-trunk-post",
        "fa_post_post",
        json!({"intent": intent.clone(), "evidence": [evidence_oid]}),
        None,
    );
    assert!(is_error, "Agent trunk post must be refused: {text}");
    let err = structured_error(&text);
    assert_eq!(
        err["refusal_id"],
        json!("FA-REF-013"),
        "Agent trunk post expected FA-REF-013: {text}"
    );
    assert_eq!(
        book_info_data(&built.book_dir),
        before,
        "refused Agent trunk post must leave book state unchanged"
    );
    rec.set_last_projection("refusal=FA-REF-013 book_unchanged=true");

    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "agent-draft-new",
        "fa_draft_manage",
        json!({"action": "new", "name": "mcp-walkthrough-draft"}),
        Some("draft=mcp-walkthrough-draft opened=true".into()),
    );
    assert!(!is_error, "Agent opens its own draft: {text}");

    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "agent-draft-plan",
        "fa_post_post",
        json!({
            "intent": intent,
            "evidence": [evidence_oid],
            "draft": "mcp-walkthrough-draft",
        }),
        None,
    );
    assert!(!is_error, "Agent plans into its draft: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).expect("draft planned");
    let entry = planned["entry"].as_str().expect("planned entry vid");
    rec.redactor.bind(entry, "$E_DRAFT_PLANNED");
    let (code, shown, _) = cli_book(
        &built.book_dir,
        &[
            "entry".into(),
            "show".into(),
            entry.to_string(),
            "--json".into(),
        ],
    );
    assert_eq!(code, 0, "{shown}");
    assert!(
        shown.contains("\"found\":false"),
        "draft entry must not exist on trunk: {shown}"
    );
    rec.set_last_projection("draft=mcp-walkthrough-draft planned=true on_trunk=false");
}

/// Exercise `FA-REF-010` on a closed period followed by a re-dated retry that
/// `fa-mcp`'s `redated_intent` detector refuses BEFORE dispatch, while the CLI
/// admits that re-dated intent into the open period (CF row `W-P-03-CF-01`).
#[allow(clippy::too_many_arguments)]
pub fn exercise_redated_intent(
    built: &BuiltBook,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    closed_date: &str,
    open_date: &str,
    legs: JsonValue,
    evidence_oid: &str,
    key: &str,
) {
    let closed_intent = json!({
        "class": "Original",
        "effective_date": closed_date,
        "description": "Closed-period Original rehearsal",
        "idempotency_key": key,
        "legs": legs.clone(),
    });
    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "redate-closed-refusal",
        "fa_post_post",
        json!({
            "intent": closed_intent,
            "evidence": [evidence_oid],
            "dry_run": true,
        }),
        None,
    );
    assert!(is_error, "closed-period Original must refuse: {text}");
    let err = structured_error(&text);
    assert_eq!(
        err["refusal_id"],
        json!("FA-REF-010"),
        "closed-period Original expected FA-REF-010: {text}"
    );
    assert_eq!(err["exit"], json!(7), "{text}");
    rec.set_last_projection(format!("date={closed_date} refusal=FA-REF-010 exit=7"));

    let redated_intent = json!({
        "class": "Original",
        "effective_date": open_date,
        "description": "Re-dated Original retry into open period",
        "idempotency_key": key,
        "legs": legs,
    });
    let before = book_info_data(&built.book_dir);
    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "redate-detector-refusal",
        "fa_post_post",
        json!({
            "intent": redated_intent.clone(),
            "evidence": [evidence_oid],
            "dry_run": true,
        }),
        None,
    );
    assert!(
        is_error,
        "re-dated retry must be refused by redated_intent before dispatch: {text}"
    );
    let err = structured_error(&text);
    assert_eq!(
        err["detector"],
        json!("redated_intent"),
        "expected redated_intent detector: {text}"
    );
    assert_eq!(
        book_info_data(&built.book_dir),
        before,
        "pre-dispatch redated_intent refusal must leave book state unchanged"
    );
    rec.set_last_projection(format!(
        "date={open_date} detector=redated_intent book_unchanged=true cli_admits=true"
    ));

    // Confirm the CLI / kernel itself admits the exact same re-dated intent
    // because the target period is Open (the CLI half of W-P-03-CF-01).
    let file = built.work_dir.join(format!("{key}-redated.json"));
    std::fs::write(&file, redated_intent.to_string()).expect("write redated intent");
    let (code, stdout, _) = cli_book(
        &built.book_dir,
        &[
            "post".into(),
            "--intent".into(),
            file.display().to_string(),
            "--evidence".into(),
            evidence_oid.to_string(),
            "--dry-run".into(),
            "--json".into(),
        ],
    );
    assert_eq!(
        code, 0,
        "CLI/kernel must admit re-dated intent into Open period ({open_date}):\n{stdout}"
    );
}

/// Exercise `self_approval`: prepare a period lock plan via
/// `fa_time_period_transition`, then try `fa_time_approve` on its own
/// `proposal_digest` and verify the `self_approval` detector fires before
/// dispatch.
pub fn exercise_self_approval_on_lock(
    built: &BuiltBook,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    closed_period_code: &str,
) {
    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "self-approval-plan",
        "fa_time_period_transition",
        json!({
            "transition": "lock",
            "code": closed_period_code,
            "reason": "Scheduled",
            "dry_run": true,
        }),
        None,
    );
    assert!(!is_error, "lock plan preparation must succeed: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).expect("lock plan json");
    let digest = planned["proposal_digest"]
        .as_str()
        .expect("lock proposal_digest")
        .to_string();
    rec.redactor.bind(&digest, "$PROPOSAL_LOCK");
    rec.set_last_projection(format!(
        "transition=lock period={closed_period_code} planned=true"
    ));

    let head_before = head(&built.book_dir);
    let (is_error, text, _) = rec.call(
        mcp,
        "case_shaped_mistakes",
        "self-approval-refusal",
        "fa_time_approve",
        json!({"proposal": digest}),
        None,
    );
    assert!(
        is_error,
        "approving own lock proposal must be refused: {text}"
    );
    let err = structured_error(&text);
    assert_eq!(
        err["detector"],
        json!("self_approval"),
        "expected self_approval detector: {text}"
    );
    assert_eq!(
        head(&built.book_dir),
        head_before,
        "pre-dispatch self_approval refusal must leave book head unchanged"
    );
    rec.set_last_projection("detector=self_approval head_unchanged=true");
}

/// Exercise the `investigate_account` and `certify_period_reports` workflow
/// macros over `fa-mcp`.
pub fn exercise_macros(mcp: &mut Mcp, rec: &mut McpRecorder, account: &str, period_code: &str) {
    let (is_error, text, _) = rec.call(
        mcp,
        "workflow_macros",
        "investigate_account",
        "fa_macro_investigate_account",
        json!({"account": account, "period": period_code}),
        None,
    );
    assert!(!is_error, "fa_macro_investigate_account: {text}");
    let inv: JsonValue = fastmcp_rust::serde_json::from_str(&text).expect("investigate macro");
    assert_eq!(inv["macro"], json!("fa.macro.investigate_account"));
    rec.set_last_projection(format!(
        "macro=fa.macro.investigate_account account={account} period={period_code}"
    ));

    let (is_error, text, _) = rec.call(
        mcp,
        "workflow_macros",
        "certify_period_reports",
        "fa_macro_certify_period_reports",
        json!({"period": period_code}),
        None,
    );
    assert!(!is_error, "fa_macro_certify_period_reports: {text}");
    let cert: JsonValue = fastmcp_rust::serde_json::from_str(&text).expect("certify macro");
    assert_eq!(cert["macro"], json!("fa.macro.certify_period_reports"));
    rec.set_last_projection(format!(
        "macro=fa.macro.certify_period_reports period={period_code}"
    ));
}
