//! CLI vs MCP D/T/R projection parity engine (bead fa-yugf.33, A15).
//!
//! Replays a case variant's audit program (`fa_forensics_procedure`,
//! `fa_forensics_jet`, `fa_findings_record`, `fa_findings_list`,
//! `fa_query_gql`, `fa_read_explain_balance`, `fa_read_trial_balance`,
//! `fa_read_statement`, `fa_case_read`) against `fa-mcp`, runs the equivalent
//! reads through the in-process CLI on the exact same book, and compares every
//! D/T/R projection line by line.

use std::collections::BTreeSet;

use fa_oracles::cases::Case;
use fa_oracles::cases::amount::{format_amount, parse_amount};
use fa_oracles::cases::book::BookVariant;
use fa_oracles::cases::contrib::fold_periods;
use fa_oracles::cases::expect::{Expectation, ExpectationType};
use fa_oracles::cases::verdict::{RowLine, RowVerdict};
use fa_oracles::json::Json;
use fastmcp_rust::{JsonValue, json};

use super::book::BuiltBook;
use super::mcp::{Mcp, McpRecorder, cli_ok};

/// Optional test-only perturbation applied to an MCP row's projection to verify
/// that parity divergence fails loudly with both sides printed.
pub type PerturbFn = fn(&str, &mut Vec<(String, String)>);

/// Result of comparing CLI and MCP projections across one case variant.
pub struct ParityReport {
    pub lines: Vec<String>,
    pub failures: Vec<String>,
}

impl ParityReport {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }
}

fn scale_of(unit: &str) -> u8 {
    fa_registry::units_embedded()
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.code == unit))
        .map_or(2, |r| r.scale)
}

fn natural_sign(book: &BookVariant, verb: &str, target: &str) -> i128 {
    if !matches!(verb, "balance" | "tb") {
        return 1;
    }
    let Some(kind) = book
        .accounts
        .iter()
        .find(|a| a.code == target)
        .map(|a| a.account_type.as_str())
    else {
        return 1;
    };
    let credit = fa_registry::account_types_embedded()
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.name == kind))
        .is_some_and(|r| r.normal_balance == 1);
    if credit { -1 } else { 1 }
}

fn project_finding(
    built: &BuiltBook,
    finding: &JsonValue,
) -> (BTreeSet<String>, Vec<(String, String)>) {
    let mut entries = BTreeSet::new();
    let mut cites = BTreeSet::new();
    if let Some(arr) = finding.get("cites").and_then(JsonValue::as_array) {
        for c in arr {
            let kind = c.get("kind").and_then(JsonValue::as_str).unwrap_or("?");
            let entry = c.get("entry").and_then(JsonValue::as_str);
            match kind {
                "entry" => {
                    entries.insert(
                        entry
                            .and_then(|v| built.intent_for_vid(v))
                            .unwrap_or("?entry")
                            .to_string(),
                    );
                }
                "leg" => {
                    let ord = c.get("ordinal").and_then(JsonValue::as_i64).map(i128::from);
                    let leg = entry
                        .zip(ord)
                        .and_then(|(e, o)| built.legs.get(&(e.to_string(), o)).cloned())
                        .unwrap_or_else(|| "?leg".to_string());
                    cites.insert(leg);
                    if let Some(id) = entry.and_then(|v| built.intent_for_vid(v)) {
                        entries.insert(id.to_string());
                    }
                }
                "account" => {
                    let code = c
                        .get("account")
                        .and_then(JsonValue::as_str)
                        .and_then(|v| built.accounts.get(v).cloned())
                        .unwrap_or_else(|| "?account".to_string());
                    cites.insert(code);
                }
                "period" => {
                    let code = c.get("period").and_then(JsonValue::as_str);
                    let label = code
                        .and_then(|cd| {
                            built
                                .periods
                                .iter()
                                .find(|(_, v)| v.as_str() == cd)
                                .map(|(l, _)| format!("period:{l}"))
                        })
                        .unwrap_or_else(|| "?period".to_string());
                    cites.insert(label);
                }
                other => {
                    cites.insert(format!("?{other}"));
                }
            }
        }
    }
    let join = |set: &BTreeSet<String>| {
        if set.is_empty() {
            "-".to_string()
        } else {
            set.iter().cloned().collect::<Vec<_>>().join(",")
        }
    };
    let stat = finding.get("statistic");
    let severity = finding
        .get("severity")
        .and_then(JsonValue::as_str)
        .unwrap_or("-")
        .to_string();
    let stat_name = stat
        .and_then(|s| s.get("name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("-")
        .to_string();
    let stat_value = stat
        .and_then(|s| s.get("value"))
        .and_then(JsonValue::as_i64)
        .map_or_else(|| "-".to_string(), |v| v.to_string());
    let stat_scale = stat
        .and_then(|s| s.get("scale"))
        .and_then(JsonValue::as_i64)
        .map_or_else(|| "-".to_string(), |v| v.to_string());
    let proj = vec![
        ("entry".into(), join(&entries)),
        ("cite".into(), join(&cites)),
        ("severity".into(), severity),
        ("statistic_name".into(), stat_name),
        ("statistic".into(), stat_value),
        ("scale".into(), stat_scale),
    ];
    (entries, proj)
}

fn find_target_projection(
    built: &BuiltBook,
    findings: &[JsonValue],
    target_fact: Option<&str>,
    procedure_label: &str,
) -> Vec<(String, String)> {
    let mut best = None;
    for f in findings {
        let (entries, mut proj) = project_finding(built, f);
        let matches = match target_fact {
            Some(fact) => entries.contains(fact),
            None => true,
        };
        if matches {
            let mut full = vec![("procedure".into(), procedure_label.to_string())];
            full.append(&mut proj);
            best = Some(full);
            break;
        }
    }
    best.unwrap_or_else(|| {
        vec![
            ("procedure".into(), procedure_label.to_string()),
            ("finding".into(), "none".into()),
        ]
    })
}

fn explain_net_from_wire(data: &JsonValue, unit: &str, scale: u8) -> i128 {
    let mut sum = 0_i128;
    if let Some(contribs) = data.get("contributions").and_then(JsonValue::as_array) {
        for c in contribs {
            if c.get("column").and_then(JsonValue::as_str) != Some("posted") {
                continue;
            }
            let raw = c
                .get("amount")
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let Some(num) = raw.strip_suffix(unit).map(str::trim_end) else {
                continue;
            };
            let minor = parse_amount(num, scale).expect("parse explain contribution amount");
            if c.get("side").and_then(JsonValue::as_str) == Some("debit") {
                sum += minor;
            } else {
                sum -= minor;
            }
        }
    }
    sum
}

fn cli_event_wire(stdout: &str, event: &str) -> JsonValue {
    for line in stdout.lines() {
        let parsed: JsonValue =
            fastmcp_rust::serde_json::from_str(line).expect("CLI robot line JSON");
        if parsed.get("event").and_then(JsonValue::as_str) == Some(event) {
            return parsed["data"].clone();
        }
    }
    panic!("event `{event}` not found in CLI stdout:\n{stdout}");
}

fn compare_row(
    report: &mut ParityReport,
    id: &str,
    kind: &str,
    variant: &str,
    target: Option<&str>,
    cli_proj: Vec<(String, String)>,
    mut mcp_proj: Vec<(String, String)>,
    tool_call: &str,
    perturb: Option<PerturbFn>,
) -> String {
    if let Some(f) = perturb {
        f(id, &mut mcp_proj);
    }
    let equal = cli_proj == mcp_proj;
    let verdict = if equal {
        RowVerdict::Pass
    } else {
        RowVerdict::Fail
    };
    let mut cli_line_proj = cli_proj.clone();
    cli_line_proj.push(("transport".into(), "cli".into()));
    cli_line_proj.push((
        "parity".into(),
        if equal { "equal" } else { "differs" }.into(),
    ));
    let cli_row = RowLine {
        verdict,
        id: id.to_string(),
        kind: kind.to_string(),
        variant: variant.to_string(),
        target: target.map(str::to_string),
        cell: "default".into(),
        projection: cli_line_proj,
        reason: (!equal).then(|| format!("parity mismatch on {tool_call}")),
    };
    let mut mcp_line_proj = mcp_proj.clone();
    mcp_line_proj.push(("transport".into(), "mcp".into()));
    mcp_line_proj.push((
        "parity".into(),
        if equal { "equal" } else { "differs" }.into(),
    ));
    let mcp_row = RowLine {
        verdict,
        id: id.to_string(),
        kind: kind.to_string(),
        variant: variant.to_string(),
        target: target.map(str::to_string),
        cell: "default".into(),
        projection: mcp_line_proj,
        reason: (!equal).then(|| format!("parity mismatch on {tool_call}")),
    };
    report.lines.push(cli_row.to_string());
    report.lines.push(mcp_row.to_string());
    let summary = mcp_proj
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ");
    if !equal {
        let cli_s = cli_proj
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        let msg = format!("FAIL parity {id}: cli={cli_s} mcp={summary} tool={tool_call}");
        report.lines.push(msg.clone());
        report.failures.push(msg);
    }
    format!(
        "parity={} {summary}",
        if equal { "equal" } else { "differs" }
    )
}

/// Replay all D, T, R expectations (plus `fa_forensics_jet`, `fa_findings_record`,
/// `fa_findings_list`, `fa_query_gql`, `fa_read_trial_balance`, and `fa_case_read`)
/// for `variant` over `mcp` and verify projection parity against the in-process CLI.
pub fn run_parity(
    case: &Case,
    variant: &BookVariant,
    built: &BuiltBook,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    perturb: Option<PerturbFn>,
) -> ParityReport {
    let mut report = ParityReport {
        lines: Vec::new(),
        failures: Vec::new(),
    };
    let unit = &variant.book.base_unit;
    let scale = scale_of(unit);

    // 1. Run `fa_forensics_jet` family check and verify identical procedure ids vs CLI `fa jet`.
    let (err, jet_text, _) = rec.call(
        mcp,
        "audit_program",
        "jet",
        "fa_forensics_jet",
        json!({}),
        None,
    );
    assert!(!err, "fa_forensics_jet failed: {jet_text}");
    let mcp_jet: JsonValue = fastmcp_rust::serde_json::from_str(&jet_text).expect("mcp jet json");
    let (cli_jet_out, _) = cli_ok(&built.book_dir, &["jet".into(), "--json".into()]);
    let cli_jet_family = cli_event_wire(&cli_jet_out, "procedure_family");
    let mcp_jet_family = mcp_jet
        .as_array()
        .and_then(|arr| arr.last())
        .cloned()
        .unwrap_or(mcp_jet);
    let mcp_jet_ran = mcp_jet_family["ran"].as_i64().unwrap_or(-1);
    let cli_jet_ran = cli_jet_family["ran"].as_i64().unwrap_or(-2);
    assert_eq!(
        mcp_jet_ran, cli_jet_ran,
        "fa_forensics_jet ran count differs from CLI `fa jet`"
    );
    rec.set_last_projection(format!("parity=equal jet_ran={mcp_jet_ran}"));

    // 2. Replay every D expectation over `fa_forensics_procedure`, `fa_findings_record`,
    //    and `fa_findings_list`, comparing against CLI `fa procedure run` on the same book.
    if let Some(set) = case.expectations.as_ref() {
        for exp in &set.expectations {
            if exp.fields.str("book_variant") != Some(variant.stem.as_str()) {
                continue;
            }
            match exp.kind {
                ExpectationType::D => {
                    replay_d(case, variant, built, exp, mcp, rec, &mut report, perturb);
                }
                ExpectationType::T | ExpectationType::R => {
                    replay_t_or_r(
                        variant,
                        built,
                        exp,
                        unit,
                        scale,
                        mcp,
                        rec,
                        &mut report,
                        perturb,
                    );
                }
                _ => {}
            }
        }
    }

    // 3. Replay GQL read (`fa_query_gql`) and Trial Balance (`fa_read_trial_balance`) parity
    //    on the first declared period.
    if let Some(first_period) = variant.periods.first() {
        let code = built.periods[&first_period.code].clone();
        let (err, tb_text, _) = rec.call(
            mcp,
            "certified_reads",
            &first_period.code,
            "fa_read_trial_balance",
            json!({"period": code}),
            None,
        );
        assert!(!err, "fa_read_trial_balance: {tb_text}");
        let mcp_tb: JsonValue = fastmcp_rust::serde_json::from_str(&tb_text).expect("mcp tb");
        let (cli_tb_out, _) = cli_ok(
            &built.book_dir,
            &[
                "tb".into(),
                "--period".into(),
                code.clone(),
                "--json".into(),
            ],
        );
        let cli_tb = cli_event_wire(&cli_tb_out, "trial_balance");
        assert_eq!(
            mcp_tb["rows"], cli_tb["rows"],
            "fa_read_trial_balance rows diverged from CLI `fa tb`"
        );
        let row_count = mcp_tb["rows"].as_array().map_or(0, Vec::len);
        rec.set_last_projection(format!(
            "parity=equal period={} rows={row_count}",
            first_period.code
        ));

        let gql_stmt = format!("FOR PERIOD '{code}' MATCH (e:Entry) RETURN count(e) AS n");
        let (err, gql_text, _) = rec.call(
            mcp,
            "certified_reads",
            "gql",
            "fa_query_gql",
            json!({"statement": gql_stmt}),
            None,
        );
        assert!(!err, "fa_query_gql: {gql_text}");
        let mcp_gql: JsonValue = fastmcp_rust::serde_json::from_str(&gql_text).expect("mcp gql");
        let (cli_gql_out, _) = cli_ok(
            &built.book_dir,
            &["query".into(), gql_stmt, "--json".into()],
        );
        let cli_gql = cli_event_wire(&cli_gql_out, "query_result");
        assert_eq!(
            mcp_gql["rows"], cli_gql["rows"],
            "fa_query_gql rows diverged from CLI `fa query`"
        );
        rec.set_last_projection(format!(
            "parity=equal period={} gql_rows={}",
            first_period.code,
            mcp_gql["rows"].as_array().map_or(0, Vec::len)
        ));
    }

    // 4. Replay `fa_case_read` (`action: "show"`) for every opened restatement case and verify
    //    parity with CLI `fa case show`.
    for (case_label, number) in &built.cases {
        let target = number.to_string();
        let (err, case_text, _) = rec.call(
            mcp,
            "certified_reads",
            case_label,
            "fa_case_read",
            json!({"action": "show", "target": target}),
            None,
        );
        assert!(!err, "fa_case_read show {case_label}: {case_text}");
        let mcp_case: JsonValue =
            fastmcp_rust::serde_json::from_str(&case_text).expect("mcp case show");
        let (cli_case_out, _) = cli_ok(
            &built.book_dir,
            &["case".into(), "show".into(), target, "--json".into()],
        );
        let cli_case = cli_event_wire(&cli_case_out, "case");
        let extract = |v: &JsonValue| -> Vec<(String, String)> {
            let c = &v["case"];
            vec![
                ("kind".into(), "case_show".into()),
                (
                    "state".into(),
                    c["state"].as_str().unwrap_or("-").to_string(),
                ),
                (
                    "case_kind".into(),
                    c["kind"].as_str().unwrap_or("-").to_string(),
                ),
            ]
        };
        let proj = compare_row(
            &mut report,
            &format!("{}-CASE-{case_label}", case.header.id),
            "R",
            &variant.stem,
            None,
            extract(&cli_case),
            extract(&mcp_case),
            "fa_case_read",
            perturb,
        );
        rec.set_last_projection(proj);
    }

    report
}

#[allow(clippy::too_many_arguments)]
fn replay_d(
    case: &Case,
    variant: &BookVariant,
    built: &BuiltBook,
    exp: &Expectation,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    report: &mut ParityReport,
    perturb: Option<PerturbFn>,
) {
    let Some(proc_id) = exp.fields.str("procedure") else {
        return;
    };
    let version = exp.fields.int("version").unwrap_or(1);
    let selector = format!("{proc_id}@{version}");
    let known_at = built.finding_known_at.get(proc_id).copied();
    let mut proc_args = json!({"action": "run", "id": selector});
    let mut rec_args = json!({"procedure": selector});
    let mut cli_args = vec!["procedure".into(), "run".into(), selector.clone()];
    if let Some(seq) = known_at {
        proc_args["known_at"] = json!(seq.to_string());
        rec_args["known_at"] = json!(seq.to_string());
        cli_args.extend(["--known-at".into(), seq.to_string()]);
    }
    cli_args.push("--json".into());

    let (err, proc_text, _) = rec.call(
        mcp,
        "audit_program",
        &exp.id,
        "fa_forensics_procedure",
        proc_args,
        None,
    );
    assert!(!err, "fa_forensics_procedure {selector}: {proc_text}");
    let mcp_data: JsonValue = fastmcp_rust::serde_json::from_str(&proc_text).expect("mcp proc");
    let mcp_findings = mcp_data["findings"].as_array().cloned().unwrap_or_default();

    // Also exercise `fa_findings_record` + `fa_findings_list` for the procedure and confirm
    // the recorded list returns the exact same finding observations.
    let (err, rec_text, _) = rec.call(
        mcp,
        "audit_program",
        &exp.id,
        "fa_findings_record",
        rec_args,
        None,
    );
    assert!(!err, "fa_findings_record {selector}: {rec_text}");
    let rec_data: JsonValue = fastmcp_rust::serde_json::from_str(&rec_text).expect("mcp record");
    let cert = rec_data["certificate"]
        .as_str()
        .expect("recorded finding certificate");
    rec.redactor
        .bind(format!("C:{cert}"), format!("$C_MCP_FINDING_{}", exp.id));
    rec.redactor.bind(cert, format!("$MCP_FINDING_{}", exp.id));
    rec.set_last_projection(format!("recorded=ok procedure={selector}"));

    let (err, list_text, _) = rec.call(
        mcp,
        "audit_program",
        &exp.id,
        "fa_findings_list",
        json!({"certificate": format!("C:{cert}")}),
        None,
    );
    assert!(!err, "fa_findings_list {selector}: {list_text}");
    let list_data: JsonValue = fastmcp_rust::serde_json::from_str(&list_text).expect("mcp list");
    let listed_count = list_data["findings"].as_array().map_or(0, Vec::len);
    assert_eq!(
        listed_count,
        mcp_findings.len(),
        "fa_findings_list count differs from fa_forensics_procedure for {selector}"
    );
    rec.set_last_projection(format!(
        "listed_findings={listed_count} procedure={selector}"
    ));

    // Owner CLI runs after MCP (fa-7dw access receipts don't change accounting entries).
    let (cli_out, _) = cli_ok(&built.book_dir, &cli_args);
    let cli_data = cli_event_wire(&cli_out, "procedure_run");
    let cli_findings = cli_data["findings"].as_array().cloned().unwrap_or_default();

    let targets: Vec<Option<&str>> = case
        .expectations
        .as_ref()
        .map(|s| {
            s.targets_of(&exp.id)
                .map(|t| Some(t.fact.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let targets = if targets.is_empty() {
        vec![None]
    } else {
        targets
    };
    let mut last_proj = String::new();
    for target in targets {
        let cli_proj = find_target_projection(built, &cli_findings, target, &selector);
        let mcp_proj = find_target_projection(built, &mcp_findings, target, &selector);
        last_proj = compare_row(
            report,
            &exp.id,
            "D",
            &variant.stem,
            target,
            cli_proj,
            mcp_proj,
            "fa_forensics_procedure",
            perturb,
        );
    }
    // Attach the parity summary to the initial procedure call record.
    if let Some(proc_call) = rec
        .calls
        .iter_mut()
        .rev()
        .find(|c| c.tool == "fa_forensics_procedure")
    {
        proc_call.projection = Some(last_proj);
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_t_or_r(
    variant: &BookVariant,
    built: &BuiltBook,
    exp: &Expectation,
    unit: &str,
    scale: u8,
    mcp: &mut Mcp,
    rec: &mut McpRecorder,
    report: &mut ParityReport,
    perturb: Option<PerturbFn>,
) {
    let Some(read_verb) = exp.fields.str("read_verb") else {
        return;
    };
    let Some(read_target) = exp.fields.str("read_target") else {
        return;
    };
    let Some(read_coord) = exp.fields.str("read_coordinate") else {
        return;
    };
    let selector = exp.fields.str("read_selector");
    if read_verb == "case-diff" {
        if let Some(case_label) = selector.and_then(|s| s.strip_prefix("case:"))
            && let Some(&number) = built.cases.get(case_label)
        {
            let target = number.to_string();
            let (err, mcp_text, _) = rec.call(
                mcp,
                "certified_reads",
                &exp.id,
                "fa_case_read",
                json!({"action": "diff", "target": target, "statements": true}),
                None,
            );
            assert!(!err, "fa_case_read diff {}: {mcp_text}", exp.id);
            let mcp_val: JsonValue =
                fastmcp_rust::serde_json::from_str(&mcp_text).expect("mcp case diff");
            let (cli_out, _) = cli_ok(
                &built.book_dir,
                &[
                    "case".into(),
                    "diff".into(),
                    target,
                    "--statements".into(),
                    "--json".into(),
                ],
            );
            let cli_items: Vec<JsonValue> = cli_out
                .lines()
                .filter_map(|line| fastmcp_rust::serde_json::from_str::<JsonValue>(line).ok())
                .filter(|v| v.get("event").and_then(JsonValue::as_str) == Some("statement_diff"))
                .map(|v| v["data"].clone())
                .collect();
            let mcp_items: Vec<JsonValue> = match mcp_val {
                JsonValue::Array(arr) => arr,
                other => vec![other],
            };
            let proj_from = |items: &[JsonValue]| -> Vec<(String, String)> {
                let mut names: Vec<String> = items
                    .iter()
                    .filter_map(|d| {
                        let name = d.get("name").and_then(JsonValue::as_str)?;
                        let period = d.get("period").and_then(JsonValue::as_str).unwrap_or("-");
                        let changed = d
                            .get("lines")
                            .and_then(JsonValue::as_array)
                            .map_or(0, Vec::len);
                        Some(format!("{name}@{period}:{changed}"))
                    })
                    .collect();
                names.sort();
                vec![
                    ("read".into(), format!("case-diff,{case_label}")),
                    ("statements".into(), names.join(",")),
                ]
            };
            let proj = compare_row(
                report,
                &exp.id,
                exp.kind.as_str(),
                &variant.stem,
                None,
                proj_from(&cli_items),
                proj_from(&mcp_items),
                "fa_case_read",
                perturb,
            );
            rec.set_last_projection(proj);
        }
        return;
    }
    if read_verb != "balance" {
        return;
    }
    let periods = match fold_periods(variant, read_target, read_coord) {
        Ok(ps) => ps,
        Err(_) => return,
    };
    let mut mcp_total = 0_i128;
    let mut cli_total = 0_i128;
    for label in &periods {
        let code = built.periods[label].clone();
        let mut mcp_args = json!({
            "account": read_target,
            "period": code,
        });
        let mut cli_args = vec![
            "explain".to_string(),
            "balance".to_string(),
            read_target.to_string(),
            "--period".to_string(),
            code,
        ];
        match selector {
            Some("originally_reported") => {
                mcp_args["as_originally_reported"] = json!(true);
                cli_args.push("--as-originally-reported".to_string());
            }
            Some("currently_stated") => {
                mcp_args["as_currently_stated"] = json!(true);
                cli_args.push("--as-currently-stated".to_string());
            }
            _ => {}
        }
        cli_args.push("--json".to_string());

        let (err, mcp_text, _) = rec.call(
            mcp,
            "certified_reads",
            &exp.id,
            "fa_read_explain_balance",
            mcp_args,
            None,
        );
        assert!(!err, "fa_read_explain_balance {}: {mcp_text}", exp.id);
        let mcp_data: JsonValue =
            fastmcp_rust::serde_json::from_str(&mcp_text).expect("mcp explain balance");
        mcp_total += explain_net_from_wire(&mcp_data, unit, scale);

        let (cli_out, _) = cli_ok(&built.book_dir, &cli_args);
        let cli_data = cli_event_wire(&cli_out, "balance_explained");
        cli_total += explain_net_from_wire(&cli_data, unit, scale);
    }
    let sign = natural_sign(variant, read_verb, read_target);
    let read_tok = match selector {
        Some(sel) => format!(
            "{read_verb},{read_target},{read_coord},{}",
            sel.replace('_', "-")
        ),
        None => format!("{read_verb},{read_target},{read_coord}"),
    };
    let cli_proj = vec![
        ("read".into(), read_tok.clone()),
        ("value".into(), format_amount(cli_total * sign, scale)),
    ];
    let mcp_proj = vec![
        ("read".into(), read_tok),
        ("value".into(), format_amount(mcp_total * sign, scale)),
    ];
    let proj = compare_row(
        report,
        &exp.id,
        exp.kind.as_str(),
        &variant.stem,
        None,
        cli_proj,
        mcp_proj,
        "fa_read_explain_balance",
        perturb,
    );
    rec.set_last_projection(proj);
}
