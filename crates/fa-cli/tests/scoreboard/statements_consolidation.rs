//! G3-04 (`fa-bwri`, plan §19 G3): "statements and consolidation certified".
//!
//! Exercises the real `fa` producer binary and standalone `fa-verify` recipient
//! binary end-to-end across three surfaces:
//!   1. Certified financial statements (`balance-sheet`, `income-statement`):
//!      certify -> subsequent backdated entry -> byte-identical `fa replay`,
//!      live `certificate status` supersession check, and offline `fa-verify report`
//!      verification against a signed checkpoint and detached production receipt.
//!   2. Certified multi-entity consolidation (`fa consolidate --certify`) with
//!      ownership/NCI (80%/20%) and a declared intercompany elimination pair
//!      (`FA-INV-13.declared-pairs`): certify -> subsequent entry -> byte-identical
//!      `fa replay` and offline `fa-verify report` verification.
//!   3. Multi-book FX-translated consolidation (USD parent + CAD subsidiary,
//!      retained historical/closing/average rates + CTA): `fa consolidate --input ...
//!      --output native.bin` verified offline by `fa-verify multi-book` with exact
//!      run/input/plan digest pins.

use std::path::Path;
use std::process::Command;

use super::{Json, ProbeOutcome, json, tmp_dir, write_file};

const PRODUCER: &str = env!("CARGO_BIN_EXE_fa");
const RECIPIENT: &str = env!("CARGO_BIN_FILE_FA_VERIFY");

type Result<T> = std::result::Result<T, String>;

fn run_fa_lines(cwd: &Path, book: &Path, args: &[&str]) -> Result<Vec<Json>> {
    let output = Command::new(PRODUCER)
        .current_dir(cwd)
        .arg("--book")
        .arg(book)
        .args(args)
        .args(["--json", "--via", "direct"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .map_err(|e| format!("UNRUN fa {args:?}: {e}"))?;
    let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "fa {args:?} exited {}:\nstdout={stdout}\nstderr={stderr}",
            output.status
        ));
    }
    let reg = fa_cli::verbs::registry().map_err(|e| e.to_string())?;
    stdout
        .lines()
        .map(|line| {
            reg.check_line(line)
                .map_err(|e| format!("robot schema {args:?}: {e}\n{line}"))?;
            json::parse(line).map_err(|e| format!("json {args:?}: {e}\n{line}"))
        })
        .collect()
}

fn run_fa_one(cwd: &Path, book: &Path, args: &[&str]) -> Result<Json> {
    let lines = run_fa_lines(cwd, book, args)?;
    lines
        .into_iter()
        .last()
        .ok_or_else(|| format!("fa {args:?} emitted no lines"))
}

fn data(event: &Json) -> Result<&Json> {
    event
        .get("data")
        .ok_or_else(|| format!("missing data: {event:?}"))
}

fn str_field<'a>(obj: &'a Json, key: &str) -> Result<&'a str> {
    obj.get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("missing string `{key}`: {obj:?}"))
}

fn arr_field<'a>(obj: &'a Json, key: &str) -> Result<&'a [Json]> {
    obj.get(key)
        .and_then(Json::as_arr)
        .ok_or_else(|| format!("missing array `{key}`: {obj:?}"))
}

fn head_seq(cwd: &Path, book: &Path) -> Result<u64> {
    let info = run_fa_one(cwd, book, &["book", "info"])?;
    match info
        .get("coordinate")
        .and_then(|c| c.get("known_at"))
        .ok_or_else(|| format!("missing coordinate.known_at: {info:?}"))?
    {
        Json::Int(v) => u64::try_from(*v).map_err(|e| e.to_string()),
        other => Err(format!("non-integer known_at: {other:?}")),
    }
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", text.len()));
    }
    (0..text.len() / 2)
        .map(|i| {
            u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
                .map_err(|e| format!("bad hex at {i}: {e}"))
        })
        .collect()
}

fn run_fa_verify(cwd: &Path, args: &[&str], expected_exit: i32) -> Result<Json> {
    let output = Command::new(RECIPIENT)
        .current_dir(cwd)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .map_err(|e| format!("UNRUN fa-verify {args:?}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let code = output
        .status
        .code()
        .ok_or_else(|| format!("UNRUN fa-verify interrupted: {args:?}"))?;
    if code != expected_exit {
        return Err(format!(
            "fa-verify {args:?} expected exit {expected_exit}, got {code}\nstdout={stdout}\nstderr={stderr}"
        ));
    }
    json::parse(stdout.trim()).map_err(|e| format!("fa-verify json {args:?}: {e}\n{stdout}"))
}

struct VerifiedArtifacts {
    statement_bundle: String,
    statement_checkpoint: String,
    statement_receipt: String,
    statement_key: String,
    statement_expect: String,
    consolidation_bundle: String,
    consolidation_checkpoint: String,
    consolidation_receipt: String,
    consolidation_key: String,
    consolidation_expect: String,
    multi_book_bin: String,
    multi_book_run_digest: String,
    multi_book_input_digest: String,
    multi_book_plan_digest: String,
    root: std::path::PathBuf,
}

fn export_signed_checkpoint(
    cwd: &Path,
    book: &Path,
    tag: &str,
) -> Result<(String, String, String)> {
    let cp = run_fa_one(cwd, book, &["checkpoint", "create", "--grant", "witness"])?;
    let state_oid = str_field(data(&cp)?, "oid")?.to_string();
    let signed = run_fa_one(
        cwd,
        book,
        &["proof", "signed-checkpoint", "--state", &state_oid],
    )?;
    let signed_data = data(&signed)?;
    let trusted_key = str_field(signed_data, "checkpoint_public_key")?.to_string();
    let cp_bytes = unhex(str_field(signed_data, "bytes")?)?;
    let cp_path = cwd.join(format!("{tag}.checkpoint"));
    std::fs::write(&cp_path, &cp_bytes).map_err(|e| format!("write checkpoint: {e}"))?;
    Ok((state_oid, trusted_key, cp_path.display().to_string()))
}

fn verify_certified_statements(root: &Path) -> Result<(String, String, String, String, String)> {
    let book = root.join("statements-book");
    run_fa_one(
        root,
        &book,
        &["book", "create", "--name", "G3-04 Statements"],
    )?;
    let chart = write_file(
        root,
        "statements-chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    run_fa_one(root, &book, &["chart", "import", &chart])?;
    run_fa_one(root, &book, &["period", "create", "--fiscal-year", "2026"])?;
    run_fa_one(root, &book, &["period", "open", "FY2026-P02"])?;
    run_fa_one(root, &book, &["period", "open", "FY2026-P03"])?;

    let doc_path = write_file(root, "stmt-ev.txt", "G3-04 statement evidence");
    let doc = run_fa_one(
        root,
        &book,
        &[
            "document",
            "add",
            &doc_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    )?;
    let evidence = str_field(data(&doc)?, "oid")?.to_string();

    let post = |key: &str, day: &str, debit: &str, credit: &str, amt: &str| -> Result<()> {
        let intent = write_file(
            root,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{day}","legs":[{{"side":"debit","account":"{debit}","amount":"{amt} USD"}},{{"side":"credit","account":"{credit}","amount":"{amt} USD"}}]}}"#
            ),
        );
        run_fa_one(
            root,
            &book,
            &["post", "--intent", &intent, "--evidence", &evidence],
        )?;
        Ok(())
    };
    post("stmt-cap", "2026-03-01", "1000", "3000", "500.00")?;
    post("stmt-sale", "2026-03-10", "1000", "4000", "120.00")?;
    post("stmt-rent", "2026-03-11", "6000", "1000", "30.00")?;

    let mut certified = Vec::new();
    for kind in ["balance-sheet", "income-statement"] {
        let lines = run_fa_lines(
            root,
            &book,
            &["statement", kind, "--for", "FY2026-P03", "--certify"],
        )?;
        let stmt_event = lines
            .iter()
            .find(|line| line.get("event").and_then(Json::as_str) == Some("statement"))
            .ok_or_else(|| format!("statement {kind} emitted no statement event"))?;
        let cert_event = lines
            .iter()
            .find(|line| line.get("event").and_then(Json::as_str) == Some("report_certificate"))
            .ok_or_else(|| format!("statement {kind} emitted no report_certificate"))?;
        let cert_oid = str_field(data(cert_event)?, "oid")?.to_string();
        let cert_bytes = unhex(str_field(data(cert_event)?, "bytes")?)?;
        let cert = fa::ReportCertificate::decode(&cert_bytes)
            .map_err(|e| format!("decode {kind} cert: {e}"))?;
        let expect_digest = fa_verify::blake3::hex(&cert.digest);
        if cert_oid.len() != 64 {
            return Err(format!("{kind} certificate oid not 64-hex: {cert_oid}"));
        }
        certified.push((kind, cert_oid, expect_digest, data(stmt_event)?.clone()));
    }

    // Subsequent entry in the same period must supersede status while keeping
    // certified historical replay byte-identical.
    post("stmt-late", "2026-03-20", "1000", "4000", "25.00")?;

    for (kind, cert_oid, _, original_data) in &certified {
        let locator = format!("C:{cert_oid}");
        let replayed = run_fa_one(root, &book, &["replay", &locator])?;
        if str_field(&replayed, "event")? != "statement" {
            return Err(format!(
                "replay {kind} returned unexpected event: {replayed:?}"
            ));
        }
        if data(&replayed)? != original_data {
            return Err(format!("replay {kind} drifted from certified output"));
        }
        let status = run_fa_one(root, &book, &["certificate", "status", cert_oid])?;
        if str_field(data(&status)?, "status")? != "SupersededBy" {
            return Err(format!(
                "expected {kind} certificate SupersededBy after late entry, got {status:?}"
            ));
        }
    }

    let (state_oid, trusted_key, cp_path) = export_signed_checkpoint(root, &book, "stmt")?;
    let mut bs_out = None;
    for (kind, cert_oid, expect_digest, _) in &certified {
        let fab = root.join(format!("{kind}.fab")).display().to_string();
        let receipt = root.join(format!("{kind}.receipt")).display().to_string();
        let locator = format!("C:{cert_oid}");
        let produced = run_fa_one(
            root,
            &book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &locator,
                "--state",
                &state_oid,
                "--out",
                &fab,
                "--receipt-out",
                &receipt,
            ],
        )?;
        if str_field(data(&produced)?, "scope")? != "report" {
            return Err(format!(
                "statement bundle {kind} scope != report: {produced:?}"
            ));
        }
        let verified = run_fa_verify(
            root,
            &[
                "report",
                &fab,
                "--key",
                &trusted_key,
                "--checkpoint",
                &cp_path,
                "--receipt",
                &receipt,
                "--expect",
                expect_digest,
            ],
            0,
        )?;
        if str_field(&verified, "verdict")? != "verified" {
            return Err(format!(
                "fa-verify report {kind} not verified: {verified:?}"
            ));
        }
        if *kind == "balance-sheet" {
            bs_out = Some((
                fab,
                cp_path.clone(),
                receipt,
                trusted_key.clone(),
                expect_digest.clone(),
            ));
        }
    }
    bs_out.ok_or_else(|| "missing balance-sheet bundle".into())
}

fn verify_certified_single_book_consolidation(
    root: &Path,
) -> Result<(String, String, String, String, String)> {
    let book = root.join("consol-single");
    run_fa_one(
        root,
        &book,
        &[
            "book",
            "create",
            "--name",
            "G3-04 Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ],
    )?;
    let chart = write_file(
        root,
        "consol-single-chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1200","name":"IC Receivable","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment in Sub","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2100","name":"IC Payable","type":"Liability","unit":"USD"},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Retained Earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5900","name":"NCI Income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
    );
    run_fa_one(root, &book, &["chart", "import", &chart])?;
    run_fa_one(root, &book, &["period", "create", "--fiscal-year", "2026"])?;
    run_fa_one(root, &book, &["period", "open", "FY2026-P03"])?;
    run_fa_one(
        root,
        &book,
        &[
            "party",
            "relate",
            "P",
            "S",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-03-01",
            "--pct",
            "8000/10000",
        ],
    )?;

    let doc_path = write_file(root, "consol-ev.txt", "G3-04 consolidation evidence");
    let doc = run_fa_one(
        root,
        &book,
        &[
            "document",
            "add",
            &doc_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    )?;
    let evidence = str_field(data(&doc)?, "oid")?.to_string();

    let post_json = |name: &str, body: &str| -> Result<()> {
        let path = write_file(root, name, body);
        run_fa_one(
            root,
            &book,
            &["post", "--intent", &path, "--evidence", &evidence],
        )?;
        Ok(())
    };

    post_json(
        "c-p-cap.json",
        r#"{"idempotency_key":"c-p-cap","effective_date":"2026-03-01","legs":[
{"side":"debit","account":"1000","amount":"10000.00 USD","entity":"P"},
{"side":"credit","account":"3000","amount":"10000.00 USD","entity":"P"}]}"#,
    )?;
    post_json(
        "c-p-inv.json",
        r#"{"idempotency_key":"c-p-inv","effective_date":"2026-03-01","legs":[
{"side":"debit","account":"1500","amount":"4000.00 USD","entity":"P"},
{"side":"credit","account":"1000","amount":"4000.00 USD","entity":"P"}]}"#,
    )?;
    post_json(
        "c-s-cap.json",
        r#"{"idempotency_key":"c-s-cap","effective_date":"2026-03-01","legs":[
{"side":"debit","account":"1000","amount":"5000.00 USD","entity":"S"},
{"side":"credit","account":"3000","amount":"5000.00 USD","entity":"S"}]}"#,
    )?;
    post_json(
        "c-s-ops.json",
        r#"{"idempotency_key":"c-s-ops","effective_date":"2026-03-10","legs":[
{"side":"debit","account":"1000","amount":"800.00 USD","entity":"S"},
{"side":"debit","account":"5000","amount":"200.00 USD","entity":"S"},
{"side":"credit","account":"4000","amount":"1000.00 USD","entity":"S"}]}"#,
    )?;
    // Declared intercompany pair (FA-INV-13.declared-pairs): P bills S 500.00 USD.
    post_json(
        "c-ic-sale.json",
        r#"{"idempotency_key":"c-ic-sale","effective_date":"2026-03-15",
"intercompany_pairs":[{"pair_key":"ic-sale-P-S","left_leg":1,"right_leg":2}],
"legs":[
{"side":"debit","account":"1200","amount":"500.00 USD","entity":"P"},
{"side":"credit","account":"4000","amount":"500.00 USD","entity":"P"},
{"side":"debit","account":"5000","amount":"500.00 USD","entity":"S"},
{"side":"credit","account":"2100","amount":"500.00 USD","entity":"S"}]}"#,
    )?;

    let lines = run_fa_lines(
        root,
        &book,
        &["consolidate", "--period", "FY2026-P03", "--certify"],
    )?;
    let consol_event = lines
        .iter()
        .find(|line| line.get("event").and_then(Json::as_str) == Some("consolidation_run"))
        .ok_or_else(|| "consolidate --certify emitted no consolidation_run".to_string())?;
    let cert_event = lines
        .iter()
        .find(|line| line.get("event").and_then(Json::as_str) == Some("report_certificate"))
        .ok_or_else(|| "consolidate --certify emitted no report_certificate".to_string())?;
    let consol_data = data(consol_event)?;
    if arr_field(consol_data, "eliminations")?.is_empty()
        || arr_field(consol_data, "income_eliminations")?.is_empty()
    {
        return Err(format!(
            "certified consolidation missing ownership/intercompany eliminations: {consol_data:?}"
        ));
    }
    let cert_oid = str_field(data(cert_event)?, "oid")?.to_string();
    let cert_bytes = unhex(str_field(data(cert_event)?, "bytes")?)?;
    let cert = fa::ReportCertificate::decode(&cert_bytes)
        .map_err(|e| format!("decode consolidation cert: {e}"))?;
    let expect_digest = fa_verify::blake3::hex(&cert.digest);

    // Post a later entry and confirm replay reproduces the certified consolidation byte-for-byte.
    post_json(
        "c-late.json",
        r#"{"idempotency_key":"c-late","effective_date":"2026-03-25","legs":[
{"side":"debit","account":"1000","amount":"50.00 USD","entity":"P"},
{"side":"credit","account":"4000","amount":"50.00 USD","entity":"P"}]}"#,
    )?;
    let locator = format!("C:{cert_oid}");
    let replayed = run_fa_one(root, &book, &["replay", &locator])?;
    if str_field(&replayed, "event")? != "consolidation_run" {
        return Err(format!(
            "replay consolidation returned unexpected event: {replayed:?}"
        ));
    }
    if data(&replayed)? != consol_data {
        return Err("replayed consolidation drifted from certified output".into());
    }

    let (state_oid, trusted_key, cp_path) = export_signed_checkpoint(root, &book, "consol")?;
    let fab = root.join("consolidation.fab").display().to_string();
    let receipt = root.join("consolidation.receipt").display().to_string();
    let produced = run_fa_one(
        root,
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            &state_oid,
            "--out",
            &fab,
            "--receipt-out",
            &receipt,
        ],
    )?;
    if str_field(data(&produced)?, "scope")? != "report" {
        return Err(format!(
            "consolidation bundle scope != report: {produced:?}"
        ));
    }
    let verified = run_fa_verify(
        root,
        &[
            "report",
            &fab,
            "--key",
            &trusted_key,
            "--checkpoint",
            &cp_path,
            "--receipt",
            &receipt,
            "--expect",
            &expect_digest,
        ],
        0,
    )?;
    if str_field(&verified, "verdict")? != "verified" {
        return Err(format!(
            "fa-verify report consolidation not verified: {verified:?}"
        ));
    }
    Ok((fab, cp_path, receipt, trusted_key, expect_digest))
}

fn verify_multi_book_translated_consolidation(
    root: &Path,
) -> Result<(String, String, String, String)> {
    let mb_root = root.join("multi-book");
    std::fs::create_dir(&mb_root).map_err(|e| format!("mkdir multi-book: {e}"))?;
    let group = mb_root.join("group");
    let parent = mb_root.join("parent");
    let sub = mb_root.join("subsidiary");

    run_fa_one(
        &mb_root,
        &group,
        &[
            "book",
            "create",
            "--name",
            "G3-04 MB Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ],
    )?;
    run_fa_one(
        &mb_root,
        &parent,
        &[
            "book",
            "create",
            "--name",
            "G3-04 Parent USD",
            "--entity",
            "LP:Local Parent",
        ],
    )?;
    run_fa_one(
        &mb_root,
        &sub,
        &[
            "book",
            "create",
            "--name",
            "G3-04 Sub CAD",
            "--base-unit",
            "CAD",
            "--entity",
            "LS:Local Sub",
        ],
    )?;

    let charts = [
        (
            &group,
            "g-chart.json",
            r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"3300","name":"CTA","type":"Equity","unit":"USD"},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
        ),
        (
            &parent,
            "p-chart.json",
            r#"{"accounts":[
{"code":"P100","name":"Parent cash","type":"Asset","unit":"USD"},
{"code":"P150","name":"Parent investment","type":"Asset","unit":"USD"},
{"code":"P300","name":"Parent capital","type":"Equity","unit":"USD"},
{"code":"P400","name":"Parent revenue","type":"Revenue","unit":"USD"}]}"#,
        ),
        (
            &sub,
            "s-chart.json",
            r#"{"accounts":[
{"code":"S100","name":"Sub cash","type":"Asset","unit":"CAD"},
{"code":"S300","name":"Sub capital","type":"Equity","unit":"CAD","roles":["contributed_capital"]},
{"code":"S310","name":"Sub RE","type":"Equity","unit":"CAD","roles":["retained_earnings"]},
{"code":"S400","name":"Sub revenue","type":"Revenue","unit":"CAD"},
{"code":"S500","name":"Sub expense","type":"Expense","unit":"CAD"}]}"#,
        ),
    ];
    for (book, filename, body) in charts {
        let path = write_file(&mb_root, filename, body);
        run_fa_one(&mb_root, book, &["chart", "import", &path])?;
        run_fa_one(
            &mb_root,
            book,
            &["period", "create", "--fiscal-year", "2026"],
        )?;
        run_fa_one(&mb_root, book, &["period", "open", "FY2026-P03"])?;
    }

    let add_ev = |book: &Path, name: &str| -> Result<String> {
        let p = write_file(&mb_root, name, "multi-book evidence");
        let doc = run_fa_one(
            &mb_root,
            book,
            &[
                "document",
                "add",
                &p,
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        )?;
        Ok(str_field(data(&doc)?, "oid")?.to_string())
    };
    let p_ev = add_ev(&parent, "mb-p-ev.txt")?;
    let s_ev = add_ev(&sub, "mb-s-ev.txt")?;

    let post = |book: &Path,
                entity: &str,
                unit: &str,
                ev: &str,
                date: &str,
                key: &str,
                legs: &[(&str, &str, &str)]|
     -> Result<()> {
        let legs_json = legs
            .iter()
            .map(|(side, acct, amt)| {
                format!(
                    r#"{{"side":"{side}","account":"{acct}","amount":"{amt} {unit}","entity":"{entity}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let path = write_file(
            &mb_root,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","evidence":["{ev}"],"legs":[{legs_json}]}}"#
            ),
        );
        run_fa_one(&mb_root, book, &["post", "--intent", &path])?;
        Ok(())
    };
    post(
        &parent,
        "LP",
        "USD",
        &p_ev,
        "2026-03-01",
        "mb-p-cap",
        &[
            ("debit", "P100", "10000.00"),
            ("credit", "P300", "10000.00"),
        ],
    )?;
    post(
        &parent,
        "LP",
        "USD",
        &p_ev,
        "2026-03-01",
        "mb-p-inv",
        &[("debit", "P150", "5600.00"), ("credit", "P100", "5600.00")],
    )?;
    post(
        &sub,
        "LS",
        "CAD",
        &s_ev,
        "2026-03-01",
        "mb-s-cap",
        &[
            ("debit", "S100", "10000.00"),
            ("credit", "S300", "10000.00"),
        ],
    )?;
    post(
        &sub,
        "LS",
        "CAD",
        &s_ev,
        "2026-03-15",
        "mb-s-ops",
        &[
            ("debit", "S100", "2000.00"),
            ("debit", "S500", "1000.00"),
            ("credit", "S400", "3000.00"),
        ],
    )?;

    let add_rate = |name: &str,
                    purpose: &str,
                    date: &str,
                    num: &str,
                    den: &str|
     -> Result<String> {
        let path = write_file(
            &mb_root,
            &format!("{name}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"CAD","rate_num":"{num}","rate_den":"{den}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1777593600000000000,"purpose":"{purpose}","source":"g3-04-{name}"}}"#
            ),
        );
        let rate = run_fa_one(&mb_root, &sub, &["fx", "rate", "add", "--from-json", &path])?;
        Ok(str_field(data(&rate)?, "oid")?.to_string())
    };
    let hist = add_rate("mb-hist", "spot_close", "2026-03-01", "7", "10")?;
    let close = add_rate("mb-close", "period_close", "2026-03-31", "3", "4")?;
    let avg = add_rate("mb-avg", "period_average", "2026-03-31", "18", "25")?;

    run_fa_one(
        &mb_root,
        &group,
        &[
            "party",
            "relate",
            "P",
            "S",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-03-01",
            "--pct",
            "8000/10000",
        ],
    )?;

    let g_head = head_seq(&mb_root, &group)?;
    let p_head = head_seq(&mb_root, &parent)?;
    let s_head = head_seq(&mb_root, &sub)?;

    let manifest = write_file(
        &mb_root,
        "manifest.json",
        &format!(
            r#"{{"members":[
{{"entity":"P","book":"parent","period":"FY2026-P03","known_at":{p_head},"mapping_version":1,"accounts":{{"P100":"1000","P150":"1500","P300":"3000","P400":"4000"}}}},
{{"entity":"S","book":"subsidiary","period":"FY2026-P03","known_at":{s_head},"mapping_version":7,"accounts":{{"S100":"1000","S300":"3000","S310":"3100","S400":"4000","S500":"5000"}},"translation":{{"cta_account":"3300","closing_rate":"D:{close}","average_rate":"{avg}","historical_rates":["{hist}"]}}}}
]}}"#
        ),
    );
    let out_bin = mb_root.join("translated.bin").display().to_string();
    let exported = run_fa_one(
        &mb_root,
        &group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &g_head.to_string(),
            "--input",
            &manifest,
            "--output",
            &out_bin,
        ],
    )?;
    let exp_data = data(&exported)?;
    let run_digest = str_field(exp_data, "translation_run_digest")?.to_string();
    let input_digest = str_field(exp_data, "translation_source_input_digest")?.to_string();
    let plan_digest = str_field(exp_data, "translation_plan_digest")?.to_string();

    let verified = run_fa_verify(
        &mb_root,
        &[
            "multi-book",
            &out_bin,
            "--expect-run-digest",
            &run_digest,
            "--expect-input-digest",
            &input_digest,
            "--expect-plan-digest",
            &plan_digest,
        ],
        0,
    )?;
    if str_field(&verified, "verdict")? != "verified" {
        return Err(format!("fa-verify multi-book not verified: {verified:?}"));
    }
    Ok((out_bin, run_digest, input_digest, plan_digest))
}

fn execute(tag: &str) -> Result<VerifiedArtifacts> {
    let root = tmp_dir(tag);
    let (
        statement_bundle,
        statement_checkpoint,
        statement_receipt,
        statement_key,
        statement_expect,
    ) = verify_certified_statements(&root)?;
    let (
        consolidation_bundle,
        consolidation_checkpoint,
        consolidation_receipt,
        consolidation_key,
        consolidation_expect,
    ) = verify_certified_single_book_consolidation(&root)?;
    let (multi_book_bin, multi_book_run_digest, multi_book_input_digest, multi_book_plan_digest) =
        verify_multi_book_translated_consolidation(&root)?;
    Ok(VerifiedArtifacts {
        statement_bundle,
        statement_checkpoint,
        statement_receipt,
        statement_key,
        statement_expect,
        consolidation_bundle,
        consolidation_checkpoint,
        consolidation_receipt,
        consolidation_key,
        consolidation_expect,
        multi_book_bin,
        multi_book_run_digest,
        multi_book_input_digest,
        multi_book_plan_digest,
        root,
    })
}

pub(super) fn g3_statements_and_consolidation_certified() -> ProbeOutcome {
    ProbeOutcome::from_check(
        execute("g3-04").map(|_| ()),
        "statements_and_consolidation_certified",
    )
}

#[test]
fn g3_04_statements_and_consolidation_probe_catches_tampering() {
    let art = execute("g3-04-neg").expect("positive G3-04 statements and consolidation pass");

    // Planted negative 1: mutating a byte of the certified balance-sheet bundle fails fa-verify.
    let mut tampered_bs = std::fs::read(&art.statement_bundle).expect("read statement bundle");
    let mid = tampered_bs.len() / 2;
    tampered_bs[mid] ^= 0xff;
    let tampered_bs_path = art.root.join("tampered-bs.fab").display().to_string();
    std::fs::write(&tampered_bs_path, &tampered_bs).expect("write tampered bs");
    let failed_bs = run_fa_verify(
        &art.root,
        &[
            "report",
            &tampered_bs_path,
            "--key",
            &art.statement_key,
            "--checkpoint",
            &art.statement_checkpoint,
            "--receipt",
            &art.statement_receipt,
            "--expect",
            &art.statement_expect,
        ],
        8,
    )
    .expect("tampered statement bundle must exit 8");
    assert_eq!(str_field(&failed_bs, "verdict").unwrap(), "failed");

    // Planted negative 2: mutating a byte of the certified consolidation bundle fails fa-verify.
    let mut tampered_consol =
        std::fs::read(&art.consolidation_bundle).expect("read consolidation bundle");
    let mid = tampered_consol.len() / 2;
    tampered_consol[mid] ^= 0xff;
    let tampered_consol_path = art.root.join("tampered-consol.fab").display().to_string();
    std::fs::write(&tampered_consol_path, &tampered_consol).expect("write tampered consol");
    let failed_consol = run_fa_verify(
        &art.root,
        &[
            "report",
            &tampered_consol_path,
            "--key",
            &art.consolidation_key,
            "--checkpoint",
            &art.consolidation_checkpoint,
            "--receipt",
            &art.consolidation_receipt,
            "--expect",
            &art.consolidation_expect,
        ],
        8,
    )
    .expect("tampered consolidation bundle must exit 8");
    assert_eq!(str_field(&failed_consol, "verdict").unwrap(), "failed");

    // Planted negative 3: wrong expected run digest fails offline multi-book verification.
    let wrong_digest = "0".repeat(64);
    assert_ne!(wrong_digest, art.multi_book_run_digest);
    let failed_mb = run_fa_verify(
        &art.root,
        &[
            "multi-book",
            &art.multi_book_bin,
            "--expect-run-digest",
            &wrong_digest,
            "--expect-input-digest",
            &art.multi_book_input_digest,
            "--expect-plan-digest",
            &art.multi_book_plan_digest,
        ],
        8,
    )
    .expect("mismatched multi-book run digest must exit 8");
    assert_eq!(str_field(&failed_mb, "verdict").unwrap(), "failed");
}
