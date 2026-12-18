//! End-to-end G2-10 witness: dry-run plans with `--confirm-plan` (`fa-we7`).
//!
//! Exercises the real `fa` binary and launch-bound MCP entrypoint across:
//! 1. `fa post --dry-run --plan-out` (zero writes) -> wrong `--confirm-plan`
//!    refused `FA-REF-007` (exit 7, zero writes) -> matching `--confirm-plan`
//!    commits `plan_committed` (exit 0).
//! 2. Dangerous `fa period close` without confirmation refused `FA-REF-007`
//!    -> `fa period close --dry-run` (zero writes) -> wrong `--confirm-plan`
//!    refused `FA-REF-007` (period stays `Open`) -> matching `--confirm-plan`
//!    commits `period_transitioned` (period now `Closed`).
//! 3. Stale plan invalidation: intervening write invalidates an earlier plan
//!    with `FA-REF-034` (exit 6, `detail.fresh_plan` returned, zero writes),
//!    and committing `detail.fresh_plan` with its fresh `certificate_digest`
//!    succeeds.
//! 4. Launch-bound MCP containment (`fa-23r`): a dangerous `voids` hold plan
//!    remains refused `FA-REF-007` (exit 7, zero writes) through the bound MCP
//!    entrypoint even when `--confirm-plan` matches, while the local owner CLI
//!    commits it with `--confirm-plan <certificate_digest>`.
//! 5. Final `fa verify registers --fiscal-year 2026` confirms `balance = fold`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json};

use super::{ProbeOutcome, tmp_dir, write_file};

fn run_fa(book: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<(i32, Json), String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("UNRUN spawn fa {args:?}: {e}"))?;
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .take()
            .ok_or_else(|| "UNRUN stdin unavailable".to_string())?
            .write_all(bytes)
            .map_err(|e| format!("UNRUN write stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("UNRUN wait fa {args:?}: {e}"))?;
    let code = output
        .status
        .code()
        .ok_or_else(|| format!("UNRUN fa {args:?} terminated by signal"))?;
    let stdout = String::from_utf8(output.stdout).map_err(|e| format!("non-UTF8 stdout: {e}"))?;
    let line = stdout.lines().last().unwrap_or("");
    let parsed = json::parse(line).map_err(|e| {
        format!(
            "fa {args:?} invalid JSON (exit {code}): {e}\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((code, parsed))
}

fn require_ok(book: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Json, String> {
    let (code, parsed) = run_fa(book, args, stdin_bytes)?;
    if code != 0 {
        return Err(format!(
            "fa {args:?} failed with exit {code}: {}",
            parsed.render()
        ));
    }
    Ok(parsed)
}

fn str_field<'a>(envelope: &'a Json, key: &str) -> Result<&'a str, String> {
    envelope
        .get("data")
        .and_then(|d| d.get(key))
        .or_else(|| envelope.get(key))
        .and_then(Json::as_str)
        .ok_or_else(|| format!("missing string `{key}` in {}", envelope.render()))
}

fn head_seq(book: &Path) -> Result<i128, String> {
    let info = require_ok(book, &["book", "info"], None)?;
    match info.get("coordinate").and_then(|c| c.get("known_at")) {
        Some(Json::Int(seq)) => Ok(*seq),
        other => Err(format!("missing known_at in book info: {other:?}")),
    }
}

fn check_g2_dry_run_confirm_plan() -> Result<(), String> {
    let dir = tmp_dir("g2-10-confirm-plan");
    let book = dir.join("book");
    let wrong_digest = "0".repeat(64);

    require_ok(&book, &["book", "create", "--name", "G2-10 Co"], None)?;
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    require_ok(&book, &["chart", "import", &chart], None)?;
    require_ok(&book, &["period", "create", "--fiscal-year", "2026"], None)?;
    require_ok(&book, &["period", "open", "FY2026-P03"], None)?;
    require_ok(&book, &["period", "open", "FY2026-P04"], None)?;

    let receipt = write_file(&dir, "receipt.txt", "G2-10 receipt evidence");
    let doc = require_ok(
        &book,
        &[
            "document",
            "add",
            &receipt,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
        None,
    )?;
    let ev = str_field(&doc, "oid")?.to_string();

    // 1. Dry-run post writes nothing; wrong --confirm-plan refuses FA-REF-007;
    //    exact --confirm-plan commits plan_committed.
    let sale_intent = write_file(
        &dir,
        "sale.json",
        r#"{"effective_date":"2026-03-10","description":"G2-10 sale","idempotency_key":"g2-10-sale","legs":[{"side":"debit","account":"1000","amount":"50.00 USD"},{"side":"credit","account":"4000","amount":"50.00 USD"}]}"#,
    );
    let sale_plan_path = dir.join("sale.plan").display().to_string();
    let seq_before_plan = head_seq(&book)?;
    let planned = require_ok(
        &book,
        &[
            "post",
            "--intent",
            &sale_intent,
            "--evidence",
            &ev,
            "--dry-run",
            "--plan-out",
            &sale_plan_path,
        ],
        None,
    )?;
    if str_field(&planned, "event")? != "plan" {
        return Err(format!("expected plan event: {}", planned.render()));
    }
    if head_seq(&book)? != seq_before_plan {
        return Err("dry-run advanced book head".into());
    }
    let cert_digest = str_field(&planned, "certificate_digest")?.to_string();
    if cert_digest == wrong_digest {
        return Err("unexpected all-zero certificate digest".into());
    }

    let (code, bad_confirm) = run_fa(
        &book,
        &[
            "commit",
            "--plan",
            &sale_plan_path,
            "--confirm-plan",
            &wrong_digest,
        ],
        None,
    )?;
    if code != 7 || str_field(&bad_confirm, "refusal_id")? != "FA-REF-007" {
        return Err(format!(
            "wrong --confirm-plan expected exit 7 / FA-REF-007, got {code}: {}",
            bad_confirm.render()
        ));
    }
    if head_seq(&book)? != seq_before_plan {
        return Err("refused --confirm-plan mutated book head".into());
    }

    let committed = require_ok(
        &book,
        &[
            "commit",
            "--plan",
            &sale_plan_path,
            "--confirm-plan",
            &cert_digest,
        ],
        None,
    )?;
    if str_field(&committed, "event")? != "plan_committed"
        || str_field(&committed, "certificate_digest")? != cert_digest
    {
        return Err(format!("unexpected commit output: {}", committed.render()));
    }

    // 2. Stale plan invalidation + fresh plan confirmation.
    let stale_intent = write_file(
        &dir,
        "stale.json",
        r#"{"effective_date":"2026-04-05","description":"G2-10 stale","idempotency_key":"g2-10-stale","legs":[{"side":"debit","account":"1000","amount":"25.00 USD"},{"side":"credit","account":"4000","amount":"25.00 USD"}]}"#,
    );
    let stale_plan = require_ok(
        &book,
        &[
            "post",
            "--intent",
            &stale_intent,
            "--evidence",
            &ev,
            "--dry-run",
        ],
        None,
    )?;
    let stale_bytes = str_field(&stale_plan, "bytes")?.to_string();
    let stale_cert = str_field(&stale_plan, "certificate_digest")?.to_string();

    // Advance book head via an intervening period close dry-run + confirmed close on P03.
    let (code, unconfirmed_close) = run_fa(
        &book,
        &["period", "close", "FY2026-P03", "--reason", "Scheduled"],
        None,
    )?;
    if code != 7 || str_field(&unconfirmed_close, "refusal_id")? != "FA-REF-007" {
        return Err(format!(
            "unconfirmed period close expected exit 7 / FA-REF-007, got {code}: {}",
            unconfirmed_close.render()
        ));
    }

    let seq_before_close = head_seq(&book)?;
    let period_plan = require_ok(
        &book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--dry-run",
        ],
        None,
    )?;
    if str_field(&period_plan, "event")? != "period_plan" {
        return Err(format!("expected period_plan: {}", period_plan.render()));
    }
    if head_seq(&book)? != seq_before_close {
        return Err("period close --dry-run advanced book head".into());
    }
    let period_bytes = str_field(&period_plan, "bytes")?.to_string();
    let period_digest = str_field(&period_plan, "proposal_digest")?.to_string();

    let (code, bad_period) = run_fa(
        &book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--plan",
            "-",
            "--confirm-plan",
            &wrong_digest,
        ],
        Some(period_bytes.as_bytes()),
    )?;
    if code != 7 || str_field(&bad_period, "refusal_id")? != "FA-REF-007" {
        return Err(format!(
            "wrong period --confirm-plan expected exit 7 / FA-REF-007, got {code}: {}",
            bad_period.render()
        ));
    }
    if head_seq(&book)? != seq_before_close {
        return Err("refused period --confirm-plan mutated book head".into());
    }

    let closed = require_ok(
        &book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--plan",
            "-",
            "--confirm-plan",
            &period_digest,
        ],
        Some(period_bytes.as_bytes()),
    )?;
    if str_field(&closed, "event")? != "period_transitioned" {
        return Err(format!("expected period_transitioned: {}", closed.render()));
    }

    // Now the earlier P04 plan is stale and must return FA-REF-034 (exit 6) with fresh_plan.
    let (code, invalidated) = run_fa(
        &book,
        &["commit", "--plan", "-", "--confirm-plan", &stale_cert],
        Some(stale_bytes.as_bytes()),
    )?;
    if code != 6 || str_field(&invalidated, "refusal_id")? != "FA-REF-034" {
        return Err(format!(
            "stale plan expected exit 6 / FA-REF-034, got {code}: {}",
            invalidated.render()
        ));
    }
    let fresh = invalidated
        .get("data")
        .and_then(|d| d.get("detail"))
        .and_then(|d| d.get("fresh_plan"))
        .ok_or_else(|| format!("missing detail.fresh_plan: {}", invalidated.render()))?;
    let fresh_bytes = fresh
        .get("bytes")
        .and_then(Json::as_str)
        .ok_or_else(|| "missing fresh_plan.bytes".to_string())?;
    let fresh_cert = fresh
        .get("certificate_digest")
        .and_then(Json::as_str)
        .ok_or_else(|| "missing fresh_plan.certificate_digest".to_string())?;
    let fresh_commit = require_ok(
        &book,
        &["commit", "--plan", "-", "--confirm-plan", fresh_cert],
        Some(fresh_bytes.as_bytes()),
    )?;
    if str_field(&fresh_commit, "event")? != "plan_committed" {
        return Err(format!(
            "fresh plan commit failed: {}",
            fresh_commit.render()
        ));
    }

    // 3. Dangerous `voids` hold resolution: bound MCP remains refused FA-REF-007
    //    even with matching --confirm-plan (fa-23r), while local owner commits.
    let hold_intent = write_file(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-04-10","description":"G2-10 hold","idempotency_key":"g2-10-hold","legs":[{"side":"debit","account":"1000","amount":"10.00 USD"},{"side":"credit","account":"4000","amount":"10.00 USD"}]}"#,
    );
    let held = require_ok(
        &book,
        &["reserve", "--intent", &hold_intent, "--evidence", &ev],
        None,
    )?;
    let void_intent = write_file(
        &dir,
        "void.json",
        &format!(
            r#"{{"effective_date":"2026-04-10","idempotency_key":"g2-10-void","resolves":"{}","disposition":"voids"}}"#,
            str_field(&held, "vid")?,
        ),
    );
    let void_plan = require_ok(
        &book,
        &["resolve", "--intent", &void_intent, "--dry-run"],
        None,
    )?;
    let void_bytes = str_field(&void_plan, "bytes")?.to_string();
    let void_cert = str_field(&void_plan, "certificate_digest")?.to_string();

    let authority = LaunchAuthority::new(
        book.clone(),
        None,
        "operator",
        LaunchProfile::Preparer,
        &["post"],
    )
    .map_err(|e| format!("launch authority: {e}"))?;
    let seq_before_void = head_seq(&book)?;
    let bound_argv = [
        "commit",
        "--plan",
        "-",
        "--confirm-plan",
        void_cert.as_str(),
        "--json",
    ]
    .map(str::to_string);
    let (bound_code, bound_out) = fa_with_authority(
        &bound_argv,
        Files {
            cwd: None,
            stdin: Stdin::Forwarded(void_bytes.as_bytes().to_vec()),
        },
        &authority,
        true,
    );
    let bound_json = json::parse(bound_out.stdout.trim())
        .map_err(|e| format!("bound void invalid json: {e}\n{}", bound_out.stdout))?;
    if bound_code != 7 || str_field(&bound_json, "refusal_id")? != "FA-REF-007" {
        return Err(format!(
            "bound MCP void with --confirm-plan must remain refused FA-REF-007, got {bound_code}: {}",
            bound_json.render()
        ));
    }
    if head_seq(&book)? != seq_before_void {
        return Err("bound MCP void refusal mutated book head".into());
    }

    let owner_void = require_ok(
        &book,
        &["commit", "--plan", "-", "--confirm-plan", &void_cert],
        Some(void_bytes.as_bytes()),
    )?;
    if str_field(&owner_void, "event")? != "plan_committed" {
        return Err(format!(
            "owner CLI confirmed void failed: {}",
            owner_void.render()
        ));
    }

    // 4. Final register fold integrity check.
    let verified = require_ok(
        &book,
        &["verify", "registers", "--fiscal-year", "2026"],
        None,
    )?;
    if str_field(&verified, "event")? != "registers_verified" {
        return Err(format!(
            "register verification failed: {}",
            verified.render()
        ));
    }
    Ok(())
}

pub(super) fn g2_dry_run_confirm_plan() -> ProbeOutcome {
    ProbeOutcome::from_check(check_g2_dry_run_confirm_plan(), "dry_run_confirm_plan_ok")
}
