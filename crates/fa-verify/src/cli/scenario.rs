//! Offline additive scenario mathematics with an independently fixed question.

use super::{
    Args, Check, Json, Read, Usage, Verdict, amount, checkpoint_check, day, h, key, load, n, s,
    subject, unhex, usage, verify_checkpoint,
};
use crate::scenario_package::{ScenarioPackageRequest, verify_scenario_package_expected};
use crate::scenario_report::{ScenarioExpectation, verify_scenario_math_expected};

pub(super) fn run(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    let file = subject(args, "a scenario bundle or privilege-safe scenario package")?;
    let math_question = args.one("--scenario-request");
    let package_question = args.one("--package-request");
    if math_question.is_some() && package_question.is_some() {
        return Err(usage(
            "choose either --scenario-request (full-prefix scenario math) or --package-request (privilege-safe scenario package), not both",
            "supply the single independently retained request matching the delivered artifact",
        ));
    }
    if package_question.is_none() && args.one("--expect-request").is_some() {
        return Err(usage(
            "--expect-request requires --package-request",
            "supply --package-request <file> obtained independently before delivery",
        ));
    }
    if let Some(package_req_path) = package_question {
        return run_package(file, package_req_path, args, read);
    }
    let question = math_question.ok_or_else(|| {
        usage(
            "scenario verification requires an independently retained --scenario-request or --package-request",
            "supply the original canonical question retained before delivery; the bundle cannot choose its own fork, policy, Plan prefix, periods, assumptions or method",
        )
    })?;
    let keys = args.all("--key");
    if keys.is_empty() {
        return Err(usage(
            "scenario verification requires a recipient-owned checkpoint key",
            "pass --key <64 hex> obtained from an independent trusted source",
        ));
    }
    let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
    let certificate_pin: Option<[u8; 32]> = args
        .one("--expect")
        .map(|raw| {
            unhex(raw)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    usage(
                        "--expect must contain exactly 64 hex characters",
                        "supply the independently retained outer ScenarioDiffCertificate digest",
                    )
                })
        })
        .transpose()?;
    if certificate_pin.is_none() && args.one("--receipt").is_none() {
        return Err(usage(
            "scenario mathematics requires a signed outer --receipt or an independent --expect certificate pin",
            "the checkpoint authenticates the journal; retain a receipt or certificate digest separately to bind the selected hypothetical computation",
        ));
    }
    let expected =
        ScenarioExpectation::decode(&load(read, question, args.hex)?).map_err(|error| {
            usage(
                format!("invalid scenario question: {error}"),
                "use the original canonical --request-out file",
            )
        })?;
    let mut checks = Vec::new();
    let expected_checkpoint = if let Some(path) = args.one("--checkpoint") {
        let signed = verify_checkpoint(&load(read, path, args.hex)?, &keys);
        checks.push(checkpoint_check(&signed));
        match signed {
            Ok(signed) => Some(signed.checkpoint),
            Err(_) => return Ok(checks),
        }
    } else {
        None
    };
    let bytes = load(read, file, args.hex)?;
    let receipt = args
        .one("--receipt")
        .map(|path| load(read, path, args.hex))
        .transpose()?;
    let report = match verify_scenario_math_expected(
        &bytes,
        &keys,
        expected_checkpoint.as_ref(),
        receipt.as_deref(),
        &expected,
        certificate_pin.as_ref(),
    ) {
        Ok(report) => report,
        Err(error) => {
            checks.push(Check {
                name: error.predicate,
                scope: "conditional_additive_scenario_math",
                verdict: Verdict::Fail,
                detail: Vec::new(),
                reason: Some(error.detail),
            });
            return Ok(checks);
        }
    };
    let mut summary = vec![
        ("bundle_digest", h(&report.bundle_digest)),
        ("certificate_digest", h(&report.certificate_digest)),
        ("method", s(report.method)),
        ("book", h(&report.expectation.book_id)),
        ("scenario", s(&report.expectation.name)),
        ("fork_at", n(report.expectation.fork_at)),
        ("intents", n(report.expectation.intents)),
        ("intents_digest", h(&report.expectation.intents_digest)),
        ("from", day(report.expectation.from)),
        ("period_rule", s(report.expectation.period_rule())),
        ("activity", Json::Bool(report.expectation.activity)),
        (
            "periods",
            Json::List(report.expectation.periods.iter().map(s).collect()),
        ),
        (
            "assumptions",
            Json::List(
                report
                    .expectation
                    .assumptions
                    .iter()
                    .map(|oid| h(oid))
                    .collect(),
            ),
        ),
        ("checked_records", n(report.checked_records as u64)),
        ("checked_intents", n(report.checked_intents as u64)),
        ("checked_documents", n(report.checked_documents as u64)),
        ("changed_rows", n(report.rows.len() as u64)),
        ("signed_receipt", Json::Bool(report.receipt.is_some())),
        ("historical_admission", s(report.historical_admission)),
        (
            "native_marker_membership",
            s(report.native_marker_membership),
        ),
        (
            "hypothetical_entries",
            s("assumed_effects_not_trunk_members"),
        ),
        ("economic_truth", s("not_judged")),
    ];
    if let Some(notice) = report.period_rule_notice() {
        summary.push(("period_rule_notice", s(notice)));
        // The method carries ordinary entries only: extra income of a year
        // the ledger had closed is still income here, not equity.
        summary.push(("scenario_year_end_close", s("not_included")));
        summary.push((
            "recorded_period_states",
            Json::List(
                report
                    .recorded_period_states
                    .iter()
                    .map(|(code, state)| Json::Obj(vec![("period", s(code)), ("state", s(*state))]))
                    .collect(),
            ),
        ));
    }
    if let Some(digest) = report.dimension_history_digest {
        summary.push(("dimension_history_digest", h(&digest)));
        summary.push((
            "checked_dimension_values",
            n(report.checked_dimension_values as u64),
        ));
        summary.push((
            "checked_prefix_dimension_associations",
            n(report.checked_prefix_dimension_associations as u64),
        ));
        summary.push((
            "checked_plan_dimension_associations",
            n(report.plan_dimensions.len() as u64),
        ));
    }
    if let Some(valuation) = &report.valuation {
        // The rows stay gross differences per unit. In the book's currency
        // each assumed entry's value was proved, not a difference (fa-9wvf).
        summary.push(("difference", s("gross_per_unit")));
        summary.push(("book_currency_difference", s("not_stated")));
        summary.push(("base_unit", n(u64::from(valuation.base_unit))));
        summary.push((
            "book_parameters_source",
            s(valuation.book_parameters_source),
        ));
        summary.push((
            "assumed_values",
            Json::List(
                valuation
                    .entries
                    .iter()
                    .map(|entry| {
                        Json::Obj(vec![
                            ("ordinal", n(entry.ordinal as u64)),
                            ("plan_record", s(format!("{:032x}", entry.plan_record))),
                            ("law", s(entry.law)),
                            (
                                "rates",
                                Json::List(entry.rates.iter().map(|oid| h(oid)).collect()),
                            ),
                            ("base_debits", amount(entry.debits)),
                            ("base_credits", amount(entry.credits)),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    checks.push(Check::pass("scenario_math", report.scope, summary));
    for planner in &report.planner_declarations {
        checks.push(Check::pass(
            "scenario_planner_declaration",
            "journaled_holder_post_op_and_leg_ceilings",
            vec![
                ("plan_record", s(format!("{:032x}", planner.plan_record))),
                ("recorded_at", n(planner.recorded_at)),
                ("holder", s(format!("{:032x}", planner.holder))),
                ("fork_period_state", s(planner.fork_period_state)),
                ("declared_issuer", s(format!("{:032x}", planner.issuer))),
                ("capability_commitment", h(&planner.capability_commitment)),
                (
                    "checked_effect_scopes",
                    Json::List(
                        planner
                            .checked_effect_scopes
                            .iter()
                            .map(|name| s(*name))
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    for leg in &report.plan_dimensions {
        checks.push(Check::pass(
            "scenario_plan_dimensions",
            "authenticated_fork_dimension_coordinates",
            vec![
                ("plan_record", s(format!("{:032x}", leg.plan_record))),
                ("leg_ordinal", n(u64::from(leg.leg_ordinal))),
                ("account", s(format!("{:032x}", leg.account))),
                ("account_code", s(&leg.account_code)),
                (
                    "dimensions",
                    Json::List(
                        leg.dimensions
                            .iter()
                            .map(|tag| {
                                Json::Obj(vec![
                                    ("dimension_id", n(u64::from(tag.dimension_id))),
                                    ("dimension", s(&tag.dimension_code)),
                                    ("value_vid", s(format!("{:032x}", tag.value_vid))),
                                    ("code", s(&tag.value_code)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    for row in &report.rows {
        checks.push(Check::pass(
            "scenario_row",
            report.scope,
            vec![
                ("account", s(format!("{:032x}", row.account))),
                ("code", s(&row.code)),
                ("name", s(&row.name)),
                ("unit", n(u64::from(row.unit))),
                ("trunk_debits", amount(row.trunk_debits)),
                ("trunk_credits", amount(row.trunk_credits)),
                ("scenario_debits", amount(row.scenario_debits)),
                ("scenario_credits", amount(row.scenario_credits)),
                ("delta", amount(row.delta)),
                ("trunk_debits_pending", amount(row.trunk_debits_pending)),
                ("trunk_credits_pending", amount(row.trunk_credits_pending)),
                (
                    "scenario_debits_pending",
                    amount(row.scenario_debits_pending),
                ),
                (
                    "scenario_credits_pending",
                    amount(row.scenario_credits_pending),
                ),
                ("pending_delta", amount(row.pending_delta)),
            ],
        ));
    }
    Ok(checks)
}

fn run_package(
    file: &str,
    request_path: &str,
    args: &Args,
    read: Read<'_>,
) -> Result<Vec<Check>, Usage> {
    let keys = args.all("--key");
    if keys.is_empty() {
        return Err(usage(
            "scenario package verification requires a recipient-owned checkpoint key",
            "pass --key <64 hex> obtained from an independent trusted source",
        ));
    }
    let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
    let pin: Option<[u8; 32]> = args
        .one("--expect")
        .map(|raw| {
            unhex(raw)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    usage(
                        "--expect must contain exactly 64 hex characters",
                        "supply an independently retained package or scenario certificate digest",
                    )
                })
        })
        .transpose()?;
    let request_pin: Option<[u8; 32]> = args
        .one("--expect-request")
        .map(|raw| {
            unhex(raw)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    usage(
                        "--expect-request must contain exactly 64 hex characters",
                        "supply the independently retained ScenarioPackageRequest digest",
                    )
                })
        })
        .transpose()?;
    if pin.is_none() && args.one("--receipt").is_none() {
        return Err(usage(
            "privilege-safe scenario package requires a signed outer --receipt or independent --expect pin",
            "retain a production receipt or package digest separately alongside --package-request",
        ));
    }
    let expected =
        ScenarioPackageRequest::decode(&load(read, request_path, args.hex)?).map_err(|error| {
            usage(
                format!("invalid scenario package request: {error}"),
                "use the independently retained canonical fa:scenario-package-request:v1 file",
            )
        })?;
    let mut checks = Vec::new();
    let expected_checkpoint = if let Some(path) = args.one("--checkpoint") {
        let signed = verify_checkpoint(&load(read, path, args.hex)?, &keys);
        checks.push(checkpoint_check(&signed));
        match signed {
            Ok(signed) => Some(signed.checkpoint),
            Err(_) => return Ok(checks),
        }
    } else {
        None
    };
    let bytes = load(read, file, args.hex)?;
    let receipt = args
        .one("--receipt")
        .map(|path| load(read, path, args.hex))
        .transpose()?;
    let report = match verify_scenario_package_expected(
        &bytes,
        &keys,
        expected_checkpoint.as_ref(),
        receipt.as_deref(),
        &expected,
        request_pin.as_ref(),
        pin.as_ref(),
    ) {
        Ok(report) => report,
        Err(error) => {
            checks.push(Check {
                name: error.predicate,
                scope: "conditional_arithmetic",
                verdict: Verdict::Fail,
                detail: Vec::new(),
                reason: Some(error.detail),
            });
            return Ok(checks);
        }
    };
    let summary = vec![
        ("scope", s(&report.scope)),
        ("method", s(report.method)),
        ("claim", s(report.claim)),
        ("policy_name", s(report.policy_name)),
        ("policy_version", n(u64::from(report.policy_version))),
        ("policy_digest", h(&report.policy_digest)),
        ("recipient", s(&report.recipient_id)),
        ("request_digest", h(&report.request_digest)),
        ("package_digest", h(&report.package_digest)),
        ("report_digest", h(&report.report_digest)),
        (
            "scenario_certificate_digest",
            h(&report.scenario_certificate_digest),
        ),
        (
            "trunk_certificate_digest",
            h(&report.trunk_certificate_digest),
        ),
        (
            "privilege_manifest_digest",
            h(&report.privilege_manifest_digest),
        ),
        ("checked_inclusions", n(report.checked_inclusions as u64)),
        ("checked_plans", n(report.checked_plans as u64)),
        ("checked_documents", n(report.checked_documents as u64)),
        ("withheld_count", n(report.withheld_count as u64)),
        ("changed_rows", n(report.rows.len() as u64)),
        ("signed_receipt", Json::Bool(report.receipt.is_some())),
        ("period_rule", s(report.period_rule)),
        (
            "trunk_baseline_attestation",
            s(report.trunk_baseline_attestation),
        ),
        ("historical_admission", s(report.historical_admission)),
        (
            "native_marker_membership",
            s(report.native_marker_membership),
        ),
        (
            "hypothetical_entries",
            s("assumed_effects_not_trunk_members"),
        ),
        ("economic_truth", s(report.economic_truth)),
    ];
    checks.push(Check::pass("scenario_package", report.claim, summary));
    for row in &report.rows {
        checks.push(Check::pass(
            "scenario_row",
            report.claim,
            vec![
                ("account", s(format!("{:032x}", row.account))),
                ("code", s(&row.code)),
                ("name", s(&row.name)),
                ("unit", n(u64::from(row.unit))),
                ("trunk_debits", amount(row.trunk_debits)),
                ("trunk_credits", amount(row.trunk_credits)),
                ("scenario_debits", amount(row.scenario_debits)),
                ("scenario_credits", amount(row.scenario_credits)),
                ("delta", amount(row.delta)),
                ("trunk_debits_pending", amount(row.trunk_debits_pending)),
                ("trunk_credits_pending", amount(row.trunk_credits_pending)),
                (
                    "scenario_debits_pending",
                    amount(row.scenario_debits_pending),
                ),
                (
                    "scenario_credits_pending",
                    amount(row.scenario_credits_pending),
                ),
                ("pending_delta", amount(row.pending_delta)),
            ],
        ));
    }
    Ok(checks)
}
