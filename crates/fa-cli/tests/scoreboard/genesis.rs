//! End-to-end witnesses for Genesis reads and prescribed posting refusals.

use super::{
    Json, ProbeOutcome, check_expectation, cli_probe_outcome, json, setup_fixture_book, substitute,
    tmp_dir,
};
use fa_registry::scoreboard::{EvidenceClass, GateCriterion, Scoreboard, StepExpectation};
use std::collections::BTreeMap;
use std::process::{Command, Output};

const PERIOD: &str = "FY2026-P03";

fn launch(args: &[&str]) -> Result<Output, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .args(args)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .map_err(|error| format!("UNRUN could not launch fa {args:?}: {error}"))?;
    if output.status.code().is_none() {
        return Err(format!("UNRUN fa {args:?} interrupted: {}", output.status));
    }
    Ok(output)
}

fn cli(book: &str, args: &[&str]) -> Result<String, String> {
    let argv = [args, &["--book", book, "--json"]].concat();
    let output = launch(&argv)?;
    if !output.status.success() {
        return Err(format!(
            "fa {args:?} returned {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| error.to_string())
}

fn event(line: &str, expected: &str) -> Result<Json, String> {
    let envelope = json::parse(line).map_err(|error| format!("{expected}: {error}"))?;
    if envelope.get("event").and_then(Json::as_str) != Some(expected) {
        return Err(format!("expected {expected}: {line}"));
    }
    Ok(envelope)
}

fn data(envelope: &Json) -> Result<&Json, String> {
    envelope
        .get("data")
        .ok_or_else(|| format!("missing event data: {envelope:?}"))
}

fn number(object: &Json, key: &str) -> Result<i128, String> {
    match object.get(key) {
        Some(Json::Int(value)) => Ok(*value),
        _ => Err(format!("missing integer {key}: {object:?}")),
    }
}

fn trial_balance(book: &str, period: &str) -> Result<Json, String> {
    let report = event(&cli(book, &["tb", "--period", period])?, "trial_balance")?;
    let coordinate = report.get("coordinate").unwrap_or(&Json::Null);
    if report
        .get("book")
        .and_then(Json::as_str)
        .is_none_or(str::is_empty)
        || coordinate.get("branch").and_then(Json::as_str) != Some("trunk")
        || number(coordinate, "known_at")? <= 0
    {
        return Err(format!("missing current trunk coordinate: {report:?}"));
    }
    data(&report)?;
    Ok(report)
}

fn check_refusal_evidence(
    criterion: &GateCriterion,
    outcome: &ProbeOutcome,
    before: &Json,
    after: &Json,
) -> Result<(), String> {
    check_expectation(
        &criterion.id,
        &criterion.expected,
        criterion.expected_exit,
        &criterion.expected_event,
        outcome,
    )?;
    let line = outcome.raw_stdout.trim();
    let envelope = event(line, "error")?;
    let error = data(&envelope)?;
    let refusal = error.get("refusal").unwrap_or(&Json::Null);
    let location = refusal.get("where").unwrap_or(&Json::Null);
    let why = refusal.get("why").unwrap_or(&Json::Null);
    let has_fields = |object: &Json, fields: &[(&str, &str)]| {
        fields
            .iter()
            .all(|(key, value)| object.get(key).and_then(Json::as_str) == Some(*value))
    };
    let correct_details = match criterion.id.as_str() {
        "GEN-09" => {
            has_fields(
                location,
                &[
                    ("unit", "USD"),
                    ("debits", "100.00 USD"),
                    ("credits", "90.00 USD"),
                    ("gap", "10.00 USD"),
                    ("short_side", "credit"),
                ],
            ) && has_fields(why, &[("law", "FA-INV-01.per-unit")])
        }
        "GEN-10" => {
            has_fields(
                location,
                &[("period", "FY2026-P01"), ("effective_date", "2026-01-15")],
            ) && has_fields(
                why.get("matrix").unwrap_or(&Json::Null),
                &[("state", "Closed"), ("class", "Original")],
            )
        }
        other => return Err(format!("unknown Genesis refusal criterion {other}")),
    };
    if number(error, "exit")? != i128::from(outcome.exit)
        || refusal.get("code").and_then(Json::as_str) != outcome.refusal_id.as_deref()
        || !correct_details
    {
        return Err(format!("incorrect structured refusal: {line}"));
    }
    for field in ["book", "coordinate", "data"] {
        if before.get(field) != after.get(field) {
            return Err(format!(
                "trial balance {field} changed after refusal: before {:?}, after {:?}",
                before.get(field),
                after.get(field)
            ));
        }
    }
    Ok(())
}

pub(super) fn required_refusal(
    criterion: &GateCriterion,
    argv: &[String],
    book: &str,
) -> Result<ProbeOutcome, String> {
    if criterion.evidence_class != EvidenceClass::Cli
        || criterion.probe_kind != EvidenceClass::Cli
        || !matches!(criterion.expected, StepExpectation::Refused { .. })
    {
        return Err("expected a CLI refusal criterion".into());
    }
    if !argv.windows(2).any(|pair| pair == ["--book", book]) {
        return Err("refusal and trial balance must use the same book".into());
    }
    let period = match criterion.id.as_str() {
        "GEN-09" => PERIOD,
        "GEN-10" => "FY2026-P01",
        other => return Err(format!("unknown Genesis refusal criterion {other}")),
    };
    let before = trial_balance(book, period)?;
    let outcome = executable_probe(argv)?;
    let after = trial_balance(book, period)?;
    check_refusal_evidence(criterion, &outcome, &before, &after)?;
    Ok(outcome)
}

fn executable_probe(argv: &[String]) -> Result<ProbeOutcome, String> {
    let args: Vec<_> = argv.iter().map(String::as_str).collect();
    let output = launch(&args)?;
    let exit = output
        .status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .ok_or_else(|| format!("invalid fa process status: {}", output.status))?;
    let stdout = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok(cli_probe_outcome(exit, stdout, stderr))
}

// These test names are consumed by `local_proof_verify.sh --genesis`. A
// passed name witnesses its executed predicate in the candidate's test log.
// The independently named FA-ART-LAB-02 producer runs in the `fa` library.
macro_rules! observed_criteria {
    ($($test:ident => $id:literal),+ $(,)?) => {
        $(#[test]
        fn $test() -> Result<(), String> {
            observe_cli_criterion($id)
        })+
    };
}

observed_criteria! {
    genesis_observed_gen_01 => "GEN-01",
    genesis_observed_gen_02 => "GEN-02",
    genesis_observed_gen_03 => "GEN-03",
    genesis_observed_gen_04 => "GEN-04",
    genesis_observed_gen_05 => "GEN-05",
    genesis_observed_gen_07 => "GEN-07",
    genesis_observed_gen_08 => "GEN-08",
    genesis_observed_gen_09 => "GEN-09",
    genesis_observed_gen_10 => "GEN-10",
    genesis_observed_gen_11 => "GEN-11",
}

fn observe_cli_criterion(id: &str) -> Result<(), String> {
    let board = Scoreboard::embedded().map_err(|error| error.to_string())?;
    let criterion = board
        .gate_criteria
        .iter()
        .find(|row| row.id == id)
        .ok_or_else(|| format!("UNRUN missing {id} in the registry"))?;
    if criterion.gate != "Genesis"
        || criterion.evidence_class != EvidenceClass::Cli
        || criterion.probe_kind != EvidenceClass::Cli
    {
        return Err(format!("UNRUN {id} requires its Genesis CLI probe"));
    }
    let vars = setup_fixture_book(&tmp_dir(id));
    let book = &vars["{book}"];
    let argv = substitute(&criterion.argv, &vars);
    if matches!(id, "GEN-09" | "GEN-10") {
        return required_refusal(criterion, &argv, book).map(|_| ());
    }
    if !matches!(criterion.expected, StepExpectation::Works) {
        return Err(format!(
            "UNRUN {id} has no executable affirmative expectation"
        ));
    }
    let outcome = match id {
        "GEN-05" => ProbeOutcome::from_check(advancing_registers(&vars), "registers_refolded"),
        "GEN-07" => ProbeOutcome::from_check(replay_after_post(&vars), "trial_balance_replayed"),
        _ => executable_probe(&argv)?,
    };
    check_expectation(
        id,
        &criterion.expected,
        criterion.expected_exit,
        &criterion.expected_event,
        &outcome,
    )?;
    if matches!(id, "GEN-05" | "GEN-07") {
        return Ok(());
    }
    let post_seq = vars["{post_seq}"]
        .parse::<i128>()
        .map_err(|error| error.to_string())?;
    let line = outcome
        .raw_stdout
        .lines()
        .next()
        .ok_or("missing CLI event")?;
    let envelope = event(line, &criterion.expected_event)?;
    let payload = data(&envelope)?;
    let observed = match id {
        "GEN-01" => envelope.get("book").and_then(Json::as_str) == Some(vars["{book_id}"].as_str()),
        "GEN-02" => {
            payload.get("code").and_then(Json::as_str) == Some(PERIOD)
                && payload.get("state").and_then(Json::as_str) == Some("Open")
        }
        "GEN-03" => {
            let legs = payload
                .get("legs")
                .and_then(Json::as_arr)
                .unwrap_or_default();
            let has_leg = |leg: &Json, side| {
                leg.get("side").and_then(Json::as_str) == Some(side)
                    && leg.get("amount").and_then(Json::as_str) == Some("1250.00 USD")
            };
            payload.get("found") == Some(&Json::Bool(true))
                && number(payload, "recorded_at")? == post_seq
                && legs.len() == 2
                && legs.iter().any(|leg| has_leg(leg, "debit"))
                && legs.iter().any(|leg| has_leg(leg, "credit"))
        }
        "GEN-04" => {
            number(payload, "entries_checked")? > 0
                && number(payload, "legs_checked")? >= 2
                && payload
                    .get("drift")
                    .and_then(Json::as_arr)
                    .is_some_and(<[_]>::is_empty)
        }
        "GEN-08" => return current_cells(book, PERIOD, post_seq).map(|_| ()),
        "GEN-11" => return replay_after_post(&vars),
        _ => return Err(format!("UNRUN unknown Genesis CLI criterion {id}")),
    };
    if !observed {
        return Err(format!(
            "{id} did not witness its required journal effect: {line}"
        ));
    }
    Ok(())
}

#[test]
fn genesis_refusal_evidence_rejects_wrong_details_and_journal_changes() {
    let board = fa_registry::scoreboard::Scoreboard::embedded().expect("scoreboard");
    let vars = setup_fixture_book(&tmp_dir("genesis-refusal"));
    let book = &vars["{book}"];
    let mut observations = Vec::new();
    for (id, period, field, altered) in [
        (
            "GEN-09",
            PERIOD,
            r#""gap":"10.00 USD""#,
            r#""gap":"9.00 USD""#,
        ),
        (
            "GEN-10",
            "FY2026-P01",
            r#""state":"Closed""#,
            r#""state":"Locked""#,
        ),
    ] {
        let criterion = board
            .gate_criteria
            .iter()
            .find(|row| row.id == id)
            .expect(id);
        let argv = super::substitute(&criterion.argv, &vars);
        let before = trial_balance(book, period).expect("read current trial balance");
        let outcome = required_refusal(criterion, &argv, book).expect("prescribed refusal");
        for incorrect in [
            ProbeOutcome::ok("posted"),
            ProbeOutcome {
                exit: 4,
                ..outcome.clone()
            },
            ProbeOutcome {
                refusal_id: Some("FA-REF-002".into()),
                ..outcome.clone()
            },
        ] {
            assert!(check_refusal_evidence(criterion, &incorrect, &before, &before).is_err());
        }
        let mut incorrect = outcome.clone();
        assert!(
            incorrect.raw_stdout.contains(field),
            "missing fixture field {field}"
        );
        incorrect.raw_stdout = incorrect.raw_stdout.replacen(field, altered, 1);
        let err = check_refusal_evidence(criterion, &incorrect, &before, &before)
            .expect_err("a matching exit and code cannot substitute for refusal details");
        assert!(err.contains("incorrect structured refusal"), "{err}");
        observations.push((criterion, period, before, outcome));
    }

    post_later(&vars).expect("post a balanced later entry to the same book");
    for (criterion, period, before, outcome) in observations {
        let after = trial_balance(book, period).expect("read updated trial balance");
        let err = check_refusal_evidence(criterion, &outcome, &before, &after)
            .expect_err("a real refusal cannot establish that the journal stayed unchanged");
        assert!(err.contains("trial balance coordinate changed"), "{err}");
    }
}

fn post_later(vars: &BTreeMap<String, String>) -> Result<i128, String> {
    let output = cli(
        &vars["{book}"],
        &[
            "post",
            "--intent",
            &vars["{sale_intent_2}"],
            "--evidence",
            &vars["{doc_oid}"],
        ],
    )?;
    number(data(&event(&output, "posted")?)?, "recorded_at")
}

fn advance(book: &str) -> Result<Json, String> {
    event(
        &cli(book, &["registers", "advance", "--period", PERIOD])?,
        "registers_advanced",
    )
}

fn current_cells(book: &str, selected: &str, minimum: i128) -> Result<Json, String> {
    // Even an uninitialized or stale cache can emit registers_verified.
    // Read its actual cell comparison and frontier from the journal refold.
    let verified = event(
        &cli(book, &["verify", "registers", "--period", selected])?,
        "registers_verified",
    )?;
    let Some([period]) = data(&verified)?.get("periods").and_then(Json::as_arr) else {
        return Err(format!("missing selected period: {verified:?}"));
    };
    if period.get("period").and_then(Json::as_str) != Some(selected)
        || period.get("cache_status").and_then(Json::as_str) != Some("verified")
        || period.get("green") != Some(&Json::Bool(true))
        || period.get("stale") != Some(&Json::Bool(false))
        || number(period, "lag_entries")? != 0
        || number(period, "verified_through")? < minimum
        || number(period, "cells_checked")? == 0
        || period.get("stored_digest").and_then(Json::as_str).is_none()
        || period.get("stored_digest") != period.get("refold_digest")
    {
        return Err(format!(
            "cache does not match the current journal through {minimum}: {period:?}"
        ));
    }
    Ok(period.clone())
}

fn advancing_registers(vars: &BTreeMap<String, String>) -> Result<(), String> {
    let book = &vars["{book}"];
    let baseline = advance(book)?;
    let before = number(data(&baseline)?, "through")?;
    let posted = post_later(vars)?;
    let advanced = advance(book)?;
    let result = data(&advanced)?;
    let through = number(result, "through")?;
    if !(before < posted && posted <= through)
        || number(result, "from")? != before
        || result.get("wrote") != Some(&Json::Bool(true))
        || number(result, "entries_decoded")? == 0
    {
        return Err(format!(
            "register cursor did not consume post {posted} after {before}: {result:?}"
        ));
    }
    let verified = current_cells(book, PERIOD, through)?;
    // This fixture has posted debit and credit cells and no pending entries.
    // Require every published cell to agree with the literal fold.
    if number(&verified, "verified_through")? != through
        || number(&verified, "cells_checked")? != number(result, "cells")?
        || result.get("fold_digest") != verified.get("refold_digest")
    {
        return Err(format!(
            "advanced cells differ from the refold: {result:?} / {verified:?}"
        ));
    }
    Ok(())
}

pub(super) fn registers() -> ProbeOutcome {
    let vars = setup_fixture_book(&tmp_dir("genesis-registers"));
    ProbeOutcome::from_check(advancing_registers(&vars), "registers_refolded")
}

fn issued_report(output: &str) -> Result<(&str, Json, String), String> {
    let (original, retained) = output
        .split_once('\n')
        .ok_or("missing trial-balance line")?;
    if retained.is_empty() {
        return Err("trial balance emitted no retained certificate".into());
    }
    let report = event(original, "trial_balance")?;
    let certificate = event(retained, "report_certificate")?;
    let oid = data(&certificate)?
        .get("oid")
        .and_then(Json::as_str)
        .ok_or("missing retained certificate oid")?;
    if report.get("certificate").and_then(Json::as_str) != Some(oid)
        || certificate.get("certificate").and_then(Json::as_str) != Some(oid)
        || data(&certificate)?
            .get("output_format")
            .and_then(Json::as_str)
            != Some("fa:trial-balance:v1")
        || number(data(&report)?, "known_at")? != number(data(&certificate)?, "known_at")?
    {
        return Err(format!(
            "report and retained certificate disagree: {output}"
        ));
    }
    Ok((original, report, format!("C:{oid}")))
}

fn replay_after_post(vars: &BTreeMap<String, String>) -> Result<(), String> {
    let book = &vars["{book}"];
    let output = cli(book, &["tb", "--period", PERIOD, "--certify"])?;
    let (original, report, certificate) = issued_report(&output)?;
    let posted = post_later(vars)?;
    let current = event(&cli(book, &["tb", "--period", PERIOD])?, "trial_balance")?;
    let before = data(&report)?;
    let after = data(&current)?;
    let original_rows = before
        .get("rows")
        .and_then(Json::as_arr)
        .ok_or("missing original rows")?;
    let current_rows = after
        .get("rows")
        .and_then(Json::as_arr)
        .ok_or("missing current rows")?;
    if posted <= number(before, "known_at")?
        || number(after, "known_at")? < posted
        || original_rows.is_empty()
        || original_rows == current_rows
    {
        return Err(format!(
            "post {posted} failed to change this selected trial balance"
        ));
    }
    let replay = cli(book, &["replay", &certificate])?;
    if replay != format!("{original}\n") {
        return Err(format!(
            "replay of {certificate} changed the issued bytes\nissued: {original}\nreplay: {replay}"
        ));
    }
    Ok(())
}

pub(super) fn certified_trial_balance() -> ProbeOutcome {
    let vars = setup_fixture_book(&tmp_dir("genesis-certificate"));
    ProbeOutcome::from_check(replay_after_post(&vars), "trial_balance_replayed")
}

#[test]
fn genesis_scoreboard_requires_advanced_matching_registers() {
    let vars = setup_fixture_book(&tmp_dir("genesis-stale-registers"));
    let book = &vars["{book}"];
    // The fixture opens April but only materializes March.
    let missing = current_cells(book, "FY2026-P04", 0).unwrap_err();
    assert!(missing.contains("uninitialized"), "{missing}");
    advance(book).unwrap();
    let posted = post_later(&vars).unwrap();
    let error = current_cells(book, PERIOD, posted).unwrap_err();
    assert!(error.contains("cache does not match"), "{error}");
    let advanced = advance(book).unwrap();
    let through = number(data(&advanced).unwrap(), "through").unwrap();
    assert!(through >= posted);
    current_cells(book, PERIOD, through).unwrap();
}

#[test]
fn genesis_scoreboard_requires_replay_of_issued_trial_balance() {
    let vars = setup_fixture_book(&tmp_dir("genesis-uncertified"));
    let plain = cli(&vars["{book}"], &["tb", "--period", PERIOD]).unwrap();
    assert!(event(&plain, "trial_balance").is_ok());
    assert_eq!(
        issued_report(&plain).unwrap_err(),
        "trial balance emitted no retained certificate"
    );
    replay_after_post(&vars).unwrap();
}
