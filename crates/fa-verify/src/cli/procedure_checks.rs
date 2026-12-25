//! Forensic and statistical procedure verification checks.

use super::*;

/// Says beside the findings whether the run had anything to test, so that an
/// empty list is not read as a clean book.
fn coverage_check(coverage: Option<&crate::report::VerifiedProcedureCoverage>) -> Check {
    let Some(coverage) = coverage else {
        return Check::pass(
            "procedure_coverage",
            "not_recorded",
            vec![(
                "note",
                s(
                    "coverage not recorded: this certificate was issued before a run stated what it had to test",
                ),
            )],
        );
    };
    let mut detail = vec![
        (
            "examined",
            Json::Obj(
                coverage
                    .examined
                    .iter()
                    .map(|(kind, count)| (kind.name(), n(*count)))
                    .collect(),
            ),
        ),
        (
            "missing",
            Json::List(coverage.missing.iter().map(|kind| s(kind.name())).collect()),
        ),
    ];
    if coverage.tested_nothing() {
        detail.push((
            "note",
            s(
                "nothing was tested: the book has no record of the missing kinds, so the empty list of findings says nothing about it",
            ),
        ));
    } else if !coverage.missing.is_empty() {
        detail.push((
            "note",
            s(
                "tested in part: the book has no record of the missing kinds, so the findings say nothing about what depends on them",
            ),
        ));
    }
    Check::pass("procedure_coverage", coverage.outcome(), detail)
}

pub(super) fn procedure_checks(report: &crate::report::VerifiedProcedure) -> Vec<Check> {
    let mut summary = vec![
        ("book", h(&report.book_id)),
        ("known_at", n(report.known_at)),
        ("procedure", s(&report.procedure)),
        ("version", n(u64::from(report.version))),
        ("effective_through", day(report.effective_through)),
        ("claim", s("statistical")),
        ("evidence", s(report.parameters.evidence())),
    ];
    let parameters = report.parameters.parameters();
    if parameters.is_empty() {
        summary.push(("comparisons", n(report.comparisons)));
    } else {
        for (parameter, value) in parameters {
            summary.push((
                parameter,
                i64::try_from(value).map_or_else(|_| amount(value), Json::Int),
            ));
        }
    }
    for (name, identity) in report.parameters.inputs() {
        summary.push((name, s(identity)));
    }
    if matches!(
        report.parameters,
        crate::report::VerifiedProcedureParameters::TraceLibr { .. }
    ) {
        summary.extend([
            (
                "trace_scope",
                s("one account, source-selected native unit and legal entity"),
            ),
            ("legal_entitlement", s("not_judged")),
            ("source_document_truth", s("not_judged")),
        ]);
    }
    if matches!(
        report.parameters,
        crate::report::VerifiedProcedureParameters::CashFlowSolvency { .. }
    ) {
        let envelopes = report
            .liquidity_envelopes
            .as_ref()
            .map_or(Json::Null, |scopes| {
                Json::List(
                    scopes
                        .iter()
                        .map(|(&(unit, entity), scope)| {
                            let envelope = &scope.envelope;
                            let installment = scope.triggering_installment;
                            let mut row = vec![
                                (
                                    "triggering_entry",
                                    installment
                                        .map_or(Json::Null, |(id, ..)| s(format!("{id:032x}"))),
                                ),
                                (
                                    "triggering_ordinal",
                                    installment.map_or(Json::Null, |(_, i, ..)| n(u64::from(i))),
                                ),
                                (
                                    "triggering_due_date",
                                    installment.map_or(Json::Null, |(_, _, d, _)| {
                                        s(crate::bundle::civil(d))
                                    }),
                                ),
                                (
                                    "triggering_amount_mantissa",
                                    installment.map_or(Json::Null, |(_, _, _, remaining)| {
                                        amount(remaining)
                                    }),
                                ),
                                ("unit", n(u64::from(unit))),
                                (
                                    "entity",
                                    entity.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                                ),
                                (
                                    "first_breach_date",
                                    envelope
                                        .first_breach_date
                                        .map_or(Json::Null, |d| s(crate::bundle::civil(d))),
                                ),
                            ];
                            row.extend(super::solvency::fields(envelope));
                            row.sort_unstable_by_key(|&(key, _)| key);
                            Json::Obj(row)
                        })
                        .collect(),
                )
            });
        summary.extend([
            ("liquidity_envelopes", envelopes),
            ("maturity_source", s("selected live original entry terms; otherwise the unscheduled book screen")),
            ("scheduled_evidence", s("exact document commitments and ImportReceipts at the original recorded frontier")),
            ("source_document_contents", s("not_judged")),
            ("external_terms_truth", s("not_judged")),
            ("legal_insolvency", s("not_judged")),
        ]);
    }
    if report.parameters.is_intercompany() {
        summary.extend([
            (
                "coverage_scope",
                s("native declared pairs and live intercompany role legs"),
            ),
            ("entity_basis", s("authenticated literal leg dimensions")),
            ("posting_admission", s("not_judged")),
        ]);
    }
    summary.extend([
        ("population", n(report.population)),
        ("live_entries", n(report.live_entries)),
        ("live_legs", n(report.live_legs)),
        ("findings", n(report.findings.len() as u64)),
        ("parameters_digest", h(&report.parameters_digest)),
        ("inputs_digest", h(&report.inputs_digest)),
        ("findings_digest", h(&report.findings_digest)),
        (
            "decision_card_version",
            report
                .decision_card_version()
                .map_or(Json::Null, |v| n(u64::from(v))),
        ),
        ("decision_card_digest", h(&report.decision_card_digest)),
        ("policy_oid", h(&report.policy_oid)),
        (
            "proof_scope",
            s(
                "exact statistical replay; fraud, approval admission, rule execution and policy activation are not established",
            ),
        ),
    ]);
    summary.push((
        "calibration",
        s(match &report.calibration {
            crate::report::VerifiedProcedureCalibration::LegacyV1 => "legacy_v1_uncalibrated",
            crate::report::VerifiedProcedureCalibration::Uncalibrated
            | crate::report::VerifiedProcedureCalibration::SplitConformal {
                chosen_calibrated: false,
                ..
            } => "uncalibrated",
            crate::report::VerifiedProcedureCalibration::SplitConformal {
                chosen_calibrated: true,
                ..
            } => "split_conformal",
        }),
    ));
    if let Some(warning) = report.legacy_v1_calibration_warning() {
        summary.push(("calibration_warning", s(warning)));
    }
    summary.push((
        "coverage",
        s(report
            .coverage
            .as_ref()
            .map_or("not_recorded", |coverage| coverage.outcome())),
    ));
    let mut checks = vec![
        Check::pass("procedure_summary", "statistical_replay", summary),
        coverage_check(report.coverage.as_ref()),
    ];
    if let crate::report::VerifiedProcedureCalibration::SplitConformal {
        alpha_bps,
        sample_size,
        card_digest,
        document_oid,
        exchangeability,
        chosen_calibrated,
    } = &report.calibration
    {
        checks.push(Check::pass(
            "procedure_calibration",
            if *chosen_calibrated {
                "split_conformal"
            } else {
                "fallback_uncalibrated"
            },
            vec![
                ("alpha_bps", n(u64::from(*alpha_bps))),
                ("sample_size", n(*sample_size)),
                ("card_digest", h(card_digest)),
                ("document_oid", h(document_oid)),
                ("chosen_calibrated", Json::Bool(*chosen_calibrated)),
                ("exchangeability", s(exchangeability)),
            ],
        ));
    }
    if let Some(warning) = report.legacy_v1_calibration_warning() {
        checks.push(Check::pass(
            "procedure_decision_card",
            "legacy_v1_uncalibrated",
            vec![
                ("decision_card_version", n(1)),
                ("decision_card_digest", h(&report.decision_card_digest)),
                ("warning", s(warning)),
            ],
        ));
    }
    for finding in &report.findings {
        let value = finding.statistic.value();
        let rendered_value = if matches!(
            finding.statistic,
            crate::report::VerifiedProcedureStatistic::TracedAmount { .. }
                | crate::report::VerifiedProcedureStatistic::AgedOpenAmount { .. }
                | crate::report::VerifiedProcedureStatistic::SplitTotal { .. }
                | crate::report::VerifiedProcedureStatistic::StructuredTransfers { .. }
                | crate::report::VerifiedProcedureStatistic::RoundTrip { .. }
                | crate::report::VerifiedProcedureStatistic::RoundTripCycle { .. }
                | crate::report::VerifiedProcedureStatistic::CircularFlow { .. }
                | crate::report::VerifiedProcedureStatistic::LayeredFlow { .. }
                | crate::report::VerifiedProcedureStatistic::PartyCircularFlow { .. }
                | crate::report::VerifiedProcedureStatistic::PartyLayeredFlow { .. }
                | crate::report::VerifiedProcedureStatistic::SubsequentEventAmount { .. }
                | crate::report::VerifiedProcedureStatistic::UnrecordedLiabilityAmount { .. }
                | crate::report::VerifiedProcedureStatistic::CapitalizedExpense { .. }
                | crate::report::VerifiedProcedureStatistic::IntercompanyUndeclared { .. }
                | crate::report::VerifiedProcedureStatistic::StaleInventory { .. }
                | crate::report::VerifiedProcedureStatistic::InsolvencyDeficit { .. }
                | crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit { .. }
                | crate::report::VerifiedProcedureStatistic::CashFlowShortfall { .. }
                | crate::report::VerifiedProcedureStatistic::ScheduledCashFlowShortfall { .. }
                | crate::report::VerifiedProcedureStatistic::InvestorPrincipal { .. }
                | crate::report::VerifiedProcedureStatistic::UnresolvedInvestorCash { .. }
        ) {
            amount(value)
        } else {
            // Preserve the existing count JSON: integers through i64::MAX,
            // exact decimal strings above it. Monetary amounts are always strings.
            i64::try_from(value).map_or_else(|_| amount(value), Json::Int)
        };
        let mut details = vec![
            (
                "entry",
                finding
                    .entry
                    .map_or(Json::Null, |entry| s(format!("{entry:032x}"))),
            ),
            (
                "severity",
                s(match finding.severity {
                    0 => "info",
                    1 => "low",
                    2 => "medium",
                    3 => "high",
                    4 => "critical",
                    _ => "unknown",
                }),
            ),
            ("statistic", s(finding.statistic.name())),
            ("value", rendered_value),
            ("scale", n(u64::from(finding.statistic.scale()))),
            ("population", n(finding.population)),
        ];
        match &finding.statistic {
            crate::report::VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
                unit,
                entity,
                accounts,
                entries,
                documents,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
                unit,
                entity,
                accounts,
                entries,
                documents,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                    ),
                    (
                        "accounts",
                        Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "entries",
                        Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "documents",
                        Json::List(documents.iter().map(|oid| h(oid)).collect()),
                    ),
                ]);
                let basis =
                    if let crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
                        instruments,
                        ..
                    } = &finding.statistic
                    {
                        if instruments.is_empty() {
                            ("valuation_basis", s("authenticated_account_schedule"))
                        } else {
                            details.push((
                                "instruments",
                                Json::List(
                                    instruments
                                        .iter()
                                        .map(|id| s(format!("{id:032x}")))
                                        .collect(),
                                ),
                            ));
                            ("valuation_basis", s("authenticated_instrument_schedule"))
                        }
                    } else {
                        ("maturity_basis", s("authenticated_schedule"))
                    };
                details.push(basis);
            }
            crate::report::VerifiedProcedureStatistic::CashFlowShortfall {
                unit,
                entity,
                accounts,
                entries,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                    ),
                    (
                        "accounts",
                        Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "entries",
                        Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    ("maturity_basis", s("unscheduled_book_liability_screen")),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::IntercompanyUndeclared {
                account,
                ordinal,
                unit,
                period,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("ordinal", n(u64::from(*ordinal))),
                    ("unit", n(u64::from(*unit))),
                    ("period", period.as_deref().map_or(Json::Null, s)),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::InvestorPrincipal {
                party,
                unit,
                accounts,
                entries,
                ..
            } => {
                details.push(("party", s(format!("{party:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "accounts",
                    Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push((
                    "entries",
                    Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push(("principal_rule", s("posted_principal_transfer_v1")));
            }
            crate::report::VerifiedProcedureStatistic::UnresolvedInvestorCash {
                unit,
                accounts,
                entries,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::InsolvencyDeficit {
                unit,
                accounts,
                entries,
                ..
            } => {
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "accounts",
                    Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push((
                    "entries",
                    Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
            }
            crate::report::VerifiedProcedureStatistic::IsoWeekday { iso } => {
                details.push(("iso_weekday", n(u64::from(*iso))));
            }
            crate::report::VerifiedProcedureStatistic::SuspenseAge {
                account,
                age,
                entries,
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("age_days", n(*age)));
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::CapitalizedExpense {
                capital_asset,
                cost_accounts,
                unit,
                ..
            } => {
                details.push(("capital_asset", s(format!("{capital_asset:032x}"))));
                details.push((
                    "cost_accounts",
                    Json::List(
                        cost_accounts
                            .iter()
                            .map(|account| s(format!("{account:032x}")))
                            .collect(),
                    ),
                ));
                details.push(("unit_id", n(u64::from(*unit))));
            }
            crate::report::VerifiedProcedureStatistic::StaleInventory {
                account,
                unit,
                legs,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legs",
                        Json::List(
                            legs.iter()
                                .map(|(entry, ordinal)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{entry:032x}"))),
                                        ("ordinal", n(u64::from(*ordinal))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::AgedOpenAmount {
                account,
                unit,
                debit,
                totals,
                items,
                legs,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    ("side", s(if *debit { "debit" } else { "credit" })),
                    ("items", n(*items)),
                    (
                        "buckets",
                        Json::List(totals.iter().copied().map(amount).collect()),
                    ),
                    (
                        "legs",
                        Json::List(
                            legs.iter()
                                .map(|(entry, ordinal)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{entry:032x}"))),
                                        ("ordinal", n(u64::from(*ordinal))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundLegs { ordinals } => {
                details.push((
                    "leg_ordinals",
                    Json::List(
                        ordinals
                            .iter()
                            .map(|ordinal| n(u64::from(*ordinal)))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::AccountRoundLegs {
                account, legs, ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push((
                    "legs",
                    Json::List(
                        legs.iter()
                            .map(|(entry, ordinal)| {
                                Json::Obj(vec![
                                    ("entry", s(format!("{entry:032x}"))),
                                    ("ordinal", n(u64::from(*ordinal))),
                                ])
                            })
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::TracedAmount {
                account,
                unit,
                entries,
                ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::DaysToPeriodEnd { period, .. }
            | crate::report::VerifiedProcedureStatistic::CommitsAfterClose { period, .. } => {
                details.push(("period", s(period)));
            }
            crate::report::VerifiedProcedureStatistic::DaysBetweenPeriods {
                effective_period,
                document_period,
                ..
            } => {
                details.push(("effective_period", s(effective_period)));
                details.push(("document_period", s(document_period)));
            }
            crate::report::VerifiedProcedureStatistic::UnrecordedLiabilityAmount {
                account,
                unit,
                effective_period,
                document_period,
                ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push(("effective_period", s(effective_period)));
                details.push(("document_period", s(document_period)));
            }
            crate::report::VerifiedProcedureStatistic::DuplicateEntries { entries, .. }
            | crate::report::VerifiedProcedureStatistic::ReversalChainEntries { entries } => {
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::DaysApart { earlier, later, .. } => {
                details.push((
                    "entries",
                    Json::List(
                        [earlier, later]
                            .into_iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::PreparerAccountPostings {
                account, ..
            }
            | crate::report::VerifiedProcedureStatistic::RuleShare { account, .. } => {
                details.push(("account", s(format!("{account:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::DaysToReversal {
                original,
                reversal,
                ..
            } => {
                details.push(("original_entry", s(format!("{original:032x}"))));
                details.push(("reversal_entry", s(format!("{reversal:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::SubsequentEventAmount {
                unit,
                period,
                prior_period,
                original,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    ("period", s(period)),
                    ("prior_period", s(prior_period)),
                    (
                        "original_entry",
                        original.map_or(Json::Null, |entry| s(format!("{entry:032x}"))),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RelativeSizeFactor {
                largest_entry,
                second_entry,
                account,
                ..
            } => {
                details.push(("largest_entry", s(format!("{largest_entry:032x}"))));
                details.push(("second_entry", s(format!("{second_entry:032x}"))));
                details.push((
                    "account",
                    account.map_or(Json::Null, |account| s(format!("{account:032x}"))),
                ));
            }
            crate::report::VerifiedProcedureStatistic::SplitTotal { entries, .. } => {
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::StructuredTransfers {
                from,
                to,
                unit,
                entity,
                transfers,
                entries,
                ..
            } => {
                details.extend([
                    ("from_account", s(format!("{from:032x}"))),
                    ("to_account", s(format!("{to:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    ("transfers", n(*transfers)),
                    (
                        "entries",
                        Json::List(
                            entries
                                .iter()
                                .map(|entry| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundTrip {
                outbound,
                returned,
                from,
                to,
                unit,
                entity,
                ..
            } => {
                details.extend([
                    ("outbound_entry", s(format!("{outbound:032x}"))),
                    ("return_entry", s(format!("{returned:032x}"))),
                    ("from_account", s(format!("{from:032x}"))),
                    ("to_account", s(format!("{to:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundTripCycle {
                hops,
                unit,
                entity,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::CircularFlow {
                hops, unit, entity, ..
            }
            | crate::report::VerifiedProcedureStatistic::LayeredFlow {
                hops, unit, entity, ..
            } => {
                details.extend([
                    ("hop_count", n(hops.len() as u64)),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    (
                        "entries",
                        Json::List(
                            hops.iter()
                                .map(|(entry, _)| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                    (
                        "accounts",
                        Json::List(
                            hops.iter()
                                .map(|(_, account)| s(format!("{account:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
                if let crate::report::VerifiedProcedureStatistic::LayeredFlow {
                    destination, ..
                } = &finding.statistic
                {
                    details.push(("destination_account", s(format!("{destination:032x}"))));
                }
            }
            crate::report::VerifiedProcedureStatistic::PartyCircularFlow {
                hops,
                unit,
                entity,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::PartyLayeredFlow {
                hops,
                unit,
                entity,
                ..
            } => {
                details.extend([
                    ("hop_count", n(hops.len() as u64)),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    (
                        "entries",
                        Json::List(
                            hops.iter()
                                .map(|(entry, _)| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                    (
                        "party_nodes",
                        Json::List(
                            hops.iter()
                                .map(|(_, party)| s(format!("{party:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
                if let crate::report::VerifiedProcedureStatistic::PartyLayeredFlow {
                    destination,
                    ..
                } = &finding.statistic
                {
                    details.push(("destination_party_node", s(format!("{destination:032x}"))));
                }
            }
            crate::report::VerifiedProcedureStatistic::AccountPairOccurrences {
                first_account,
                second_account,
                ..
            } => {
                details.push(("first_account", s(format!("{first_account:032x}"))));
                details.push(("second_account", s(format!("{second_account:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::FirstDigitPopulation { counts }
            | crate::report::VerifiedProcedureStatistic::FirstDigitMad { counts, .. } => {
                details.push((
                    "first_digit_counts",
                    Json::List(counts.iter().copied().map(n).collect()),
                ));
                let scored = matches!(
                    finding.statistic,
                    crate::report::VerifiedProcedureStatistic::FirstDigitMad { .. }
                );
                details.push(("conformity_scored", Json::Bool(scored)));
                if let crate::report::VerifiedProcedureStatistic::FirstDigitMad {
                    ks_1e9,
                    chi_square_1e6,
                    ..
                } = &finding.statistic
                {
                    details.push(("ks_1e9", n(*ks_1e9)));
                    details.push(("chi_square_1e6", chi_square_1e6.map_or(Json::Null, n)));
                }
            }
            crate::report::VerifiedProcedureStatistic::DigitPopulation { counts }
            | crate::report::VerifiedProcedureStatistic::DigitMad { counts, .. } => {
                let name = if matches!(
                    report.parameters,
                    crate::report::VerifiedProcedureParameters::SecondDigit { .. }
                ) {
                    "second_digit_counts"
                } else {
                    "first_two_digits_counts"
                };
                details.push((name, Json::List(counts.iter().copied().map(n).collect())));
                let scored = matches!(
                    finding.statistic,
                    crate::report::VerifiedProcedureStatistic::DigitMad { .. }
                );
                details.push(("conformity_scored", Json::Bool(scored)));
                if let crate::report::VerifiedProcedureStatistic::DigitMad {
                    ks_1e9,
                    chi_square_1e6,
                    max_z_milli,
                    ..
                } = &finding.statistic
                {
                    details.push(("ks_1e9", n(*ks_1e9)));
                    details.push(("chi_square_1e6", chi_square_1e6.map_or(Json::Null, n)));
                    details.push(("max_z_milli", n(*max_z_milli)));
                }
            }
        }
        details.push(("narrative", s(&finding.narrative)));
        checks.push(Check::pass(
            "procedure_finding",
            "statistical_replay",
            details,
        ));
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{
        LEGACY_V1_DECISION_CARD_WARNING, VerifiedProcedure, VerifiedProcedureParameters,
    };

    fn sample_report(card: Vec<u8>) -> VerifiedProcedure {
        VerifiedProcedure {
            procedure: "jet.round_amounts".into(),
            version: 2,
            book_id: [1; 16],
            known_at: 5,
            effective_through: None,
            parameters: VerifiedProcedureParameters::RoundAmounts { round_power: 2 },
            population: 150,
            live_entries: 150,
            live_legs: 300,
            comparisons: 150,
            findings: Vec::new(),
            liquidity_envelopes: None,
            parameters_digest: [2; 32],
            inputs_digest: [3; 32],
            findings_digest: [4; 32],
            policy_oid: [5; 32],
            decision_card: card.clone(),
            decision_card_digest: [6; 32],
            calibration: if card.len() >= 6 && &card[..6] == b"FADC\x01\x00" {
                crate::report::VerifiedProcedureCalibration::LegacyV1
            } else {
                crate::report::VerifiedProcedureCalibration::Uncalibrated
            },
            coverage: None,
        }
    }

    #[test]
    fn procedure_checks_say_whether_the_run_had_anything_to_test() {
        use crate::report::{VerifiedProcedureCoverage, VerifiedRecordKind};
        let printed = |coverage| {
            let mut report = sample_report(Vec::new());
            report.coverage = coverage;
            let mut json = String::new();
            Json::List(procedure_checks(&report).iter().map(Check::json).collect())
                .write(&mut json);
            json
        };
        let before = printed(None);
        assert!(
            before.contains("\"coverage\":\"not_recorded\"")
                && before.contains("coverage not recorded")
                && !before.contains("tested\""),
            "nothing is inferred for an older certificate: {before}"
        );
        let tested = printed(Some(VerifiedProcedureCoverage {
            examined: vec![(VerifiedRecordKind::Postings, 150)],
            missing: Vec::new(),
            rest_was_tested: false,
        }));
        assert!(
            tested.contains("\"coverage\":\"tested\"") && tested.contains("\"postings\":150"),
            "{tested}"
        );
        let nothing = printed(Some(VerifiedProcedureCoverage {
            examined: vec![
                (VerifiedRecordKind::Postings, 150),
                (VerifiedRecordKind::PeriodTransitions, 0),
            ],
            missing: vec![VerifiedRecordKind::PeriodTransitions],
            rest_was_tested: false,
        }));
        assert!(
            nothing.contains("\"coverage\":\"not_tested\"")
                && nothing.contains("\"missing\":[\"period_transitions\"]")
                && nothing.contains("nothing was tested"),
            "{nothing}"
        );
        let in_part = printed(Some(VerifiedProcedureCoverage {
            examined: vec![
                (VerifiedRecordKind::Postings, 0),
                (VerifiedRecordKind::PeriodTransitions, 0),
                (VerifiedRecordKind::PostedEntries, 2),
            ],
            missing: vec![VerifiedRecordKind::PeriodTransitions],
            rest_was_tested: true,
        }));
        assert!(
            in_part.contains("\"coverage\":\"partly_tested\"")
                && in_part.contains("\"posted_entries\":2")
                && in_part.contains("\"missing\":[\"period_transitions\"]")
                && in_part.contains("tested in part")
                && !in_part.contains("nothing was tested"),
            "{in_part}"
        );
    }

    #[test]
    fn procedure_checks_reports_decision_card_version_and_warns_on_legacy_v1() {
        let mut v1_card = b"FADC".to_vec();
        v1_card.extend_from_slice(&1u16.to_le_bytes());
        let mut v1_json = String::new();
        Json::List(
            procedure_checks(&sample_report(v1_card))
                .iter()
                .map(Check::json)
                .collect(),
        )
        .write(&mut v1_json);
        assert!(v1_json.contains("\"decision_card_version\":1"), "{v1_json}");
        assert!(
            v1_json.contains(LEGACY_V1_DECISION_CARD_WARNING),
            "v1 card must print the legacy calibration warning: {v1_json}"
        );
        assert!(
            v1_json.contains("\"procedure_decision_card\"")
                && v1_json.contains("\"legacy_v1_uncalibrated\""),
            "{v1_json}"
        );

        let mut v2_card = b"FADC".to_vec();
        v2_card.extend_from_slice(&2u16.to_le_bytes());
        let mut v2_json = String::new();
        Json::List(
            procedure_checks(&sample_report(v2_card))
                .iter()
                .map(Check::json)
                .collect(),
        )
        .write(&mut v2_json);
        assert!(v2_json.contains("\"decision_card_version\":2"), "{v2_json}");
        assert!(
            !v2_json.contains(LEGACY_V1_DECISION_CARD_WARNING),
            "v2 card must not emit the legacy v1 warning: {v2_json}"
        );
    }

    #[test]
    fn procedure_checks_distinguishes_chosen_split_conformal_from_fallback() {
        let mut v2_card = b"FADC".to_vec();
        v2_card.extend_from_slice(&2u16.to_le_bytes());
        let mut chosen = sample_report(v2_card.clone());
        chosen.calibration = crate::report::VerifiedProcedureCalibration::SplitConformal {
            alpha_bps: 500,
            sample_size: 200,
            card_digest: [0x11; 32],
            document_oid: [0x22; 32],
            exchangeability: "exchangeable".into(),
            chosen_calibrated: true,
        };
        let mut chosen_json = String::new();
        Json::List(procedure_checks(&chosen).iter().map(Check::json).collect())
            .write(&mut chosen_json);
        assert!(
            chosen_json.contains("\"calibration\":\"split_conformal\""),
            "{chosen_json}"
        );
        assert!(
            chosen_json.contains("\"chosen_calibrated\":true"),
            "{chosen_json}"
        );

        let mut fallback = sample_report(v2_card);
        fallback.calibration = crate::report::VerifiedProcedureCalibration::SplitConformal {
            alpha_bps: 500,
            sample_size: 200,
            card_digest: [0x11; 32],
            document_oid: [0x22; 32],
            exchangeability: "exchangeable".into(),
            chosen_calibrated: false,
        };
        let mut fallback_json = String::new();
        Json::List(
            procedure_checks(&fallback)
                .iter()
                .map(Check::json)
                .collect(),
        )
        .write(&mut fallback_json);
        assert!(
            fallback_json.contains("\"calibration\":\"uncalibrated\""),
            "{fallback_json}"
        );
        assert!(
            fallback_json.contains("\"fallback_uncalibrated\""),
            "{fallback_json}"
        );
        assert!(
            fallback_json.contains("\"chosen_calibrated\":false"),
            "{fallback_json}"
        );
    }
}
