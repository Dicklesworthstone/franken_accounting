//! Consolidation, custom/functional statement, equity, GL, cash-flow, and statement diff/trace checks.

use super::*;

pub(super) fn consolidation_checks(report: &crate::report::VerifiedConsolidation) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "consolidation_basis",
        "recomputation",
        vec![
            ("book", h(&report.book_id)),
            ("branch", h(&report.branch_id)),
            ("known_at", n(report.known_at)),
            ("period", s(&report.period)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "base_unit",
                report
                    .base_unit
                    .map_or(Json::Null, |unit| n(u64::from(unit))),
            ),
            (
                "valuation_basis",
                s(if report.base_unit.is_some() {
                    "retained-base-amounts"
                } else {
                    "native-units"
                }),
            ),
            ("rounding_law", s(report.rounding_law)),
            ("run_digest", h(&report.run_digest)),
            ("book_parameters_source", s(report.book_parameters_source)),
            (
                "ownership_and_roles",
                s("authenticated historical journal controls"),
            ),
            (
                "method",
                s("one-book cost investment elimination and direct noncontrolling interests"),
            ),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    for member in &report.members {
        checks.push(Check::pass(
            "consolidation_member",
            "recomputation",
            vec![
                ("entity", s(&member.code)),
                ("name", s(&member.name)),
                ("parent", member.parent.as_ref().map_or(Json::Null, s)),
                (
                    "ownership_bps",
                    member
                        .ownership_bps
                        .map_or(Json::Null, |value| n(u64::from(value))),
                ),
            ],
        ));
    }
    for (column, eliminations) in [
        ("stock", &report.eliminations),
        ("income", &report.income_eliminations),
    ] {
        for elimination in eliminations {
            checks.push(Check::pass(
                "consolidation_elimination",
                "recomputation",
                vec![
                    ("column", s(column)),
                    ("code", s(&elimination.code)),
                    ("description", s(&elimination.description)),
                    ("unit", n(u64::from(elimination.unit_id))),
                    ("legs", n(elimination.legs.len() as u64)),
                ],
            ));
            for leg in &elimination.legs {
                checks.push(Check::pass(
                    "consolidation_elimination_leg",
                    "recomputation",
                    vec![
                        ("column", s(column)),
                        ("code", s(&elimination.code)),
                        ("entity", h(&leg.entity_id)),
                        ("account", s(format!("{:032x}", leg.account_id))),
                        ("unit", n(u64::from(leg.unit_id))),
                        ("debits", amount(leg.debits)),
                        ("credits", amount(leg.credits)),
                    ],
                ));
            }
        }
    }
    for equity in &report.equity_reconciliations {
        checks.push(Check::pass(
            "consolidation_equity_reconciliation",
            "recomputation",
            vec![
                ("unit", n(u64::from(equity.unit_id))),
                ("parent_total_equity", amount(equity.parent_total_equity)),
                (
                    "subsidiaries_total_equity",
                    amount(equity.subsidiaries_total_equity),
                ),
                ("equity_eliminations", amount(equity.equity_eliminations)),
                (
                    "noncontrolling_interest_equity",
                    amount(equity.non_controlling_interest_equity),
                ),
                (
                    "controlling_interest_equity",
                    amount(equity.controlling_interest_equity),
                ),
                (
                    "consolidated_total_equity",
                    amount(equity.consolidated_total_equity),
                ),
            ],
        ));
    }
    checks
}

pub(super) fn regulatory_schedule_checks(
    report: &crate::report::VerifiedRegulatorySchedule,
) -> Vec<Check> {
    vec![Check::pass(
        "regulatory_schedule_recomputation",
        "recomputation",
        vec![
            ("form", s(report.form)),
            ("schedule", s(&report.schedule_code)),
            ("instruction_version", s(&report.instruction_version)),
            ("schedule_digest", h(&report.schedule_digest)),
            ("calculation", s("general_ledger_projection")),
            (
                "definition_binding",
                s("complete schedule and declared inputs bound by the certificate"),
            ),
            (
                "declared_inputs",
                Json::List(
                    report
                        .declared_instrument_inputs
                        .iter()
                        .map(|input| {
                            Json::Obj(vec![
                                ("line", s(&input.line_code)),
                                ("instrument_kind", s(&input.instrument_kind)),
                                ("attribute", s(&input.attribute_name)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "instrument_inputs_read",
                Json::Bool(report.instrument_inputs_read),
            ),
            ("instrument_values", s("not_judged")),
            ("published_regulatory_instructions", s("not_judged")),
            ("regulatory_compliance", s("not_judged")),
        ],
    )]
}

pub(super) fn custom_activation_checks(
    activation: &crate::report::VerifiedCustomActivation,
    definition_digest: &[u8; 32],
) -> Vec<Check> {
    vec![Check::pass(
        "custom_statement_recomputation",
        "recomputation",
        vec![
            ("definition_digest", h(definition_digest)),
            ("activation", s(format!("{:032x}", activation.activation))),
            ("activated_at", n(activation.activated_at)),
            ("effective_from", day(Some(activation.effective_from))),
            ("reviewed_chart_digest", h(&activation.chart_digest)),
            (
                "definition_binding",
                s("exact definition digest and identity in the authenticated activation control"),
            ),
            (
                "mapping_partition",
                s("complete reviewed chart and every exact report column"),
            ),
            (
                "approval_references",
                n(activation.approval_refs.len() as u64),
            ),
            (
                "approval_admission_verified",
                Json::Bool(activation.approval_admission_verified),
            ),
            (
                "definition_birth_verified",
                Json::Bool(activation.definition_birth_verified),
            ),
            ("approval_row_birth", s("not_judged")),
            ("human_profiles", s("not_judged")),
            ("separation_of_duties", s("not_judged")),
            ("security_policy_admission", s("not_judged")),
            ("registry_activation", s("not_judged")),
        ],
    )]
}

pub(super) fn custom_statement_checks(
    report: &crate::report::VerifiedCustomStatement,
) -> Vec<Check> {
    let mut checks =
        custom_activation_checks(&report.activation, &report.statement.definition_digest);
    if let Some(base_unit) = report.functional_unit {
        checks.push(Check::pass(
            "functional_custom_statement_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "rate_visibility",
                    s("complete authenticated import history at or before first use"),
                ),
                (
                    "book_parameters_source",
                    report.book_parameters_source.map_or(Json::Null, s),
                ),
                ("genesis_registration", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
            ],
        ));
    }
    checks.extend(custom_presentation_checks(report.presented.as_ref()));
    checks
}

pub(super) fn custom_presentation_checks(
    presented: Option<&crate::report::VerifiedPresentedStatement>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(presented) = presented {
        checks.push(Check::pass(
            "custom_statement_presentation",
            "recomputation",
            vec![
                ("rounding_law", n(u64::from(presented.rounding_law))),
                (
                    "scale_reduction_digits",
                    n(u64::from(presented.scale_reduction_digits)),
                ),
                ("divisor", amount(presented.divisor)),
                (
                    "rounding_errors",
                    s("presented mantissas times the declared divisor minus exact mantissas"),
                ),
            ],
        ));
        for line in &presented.lines {
            checks.push(Check::pass(
                "custom_statement_presented_line",
                "recomputation",
                vec![
                    ("code", s(&line.code)),
                    ("label", s(&line.label)),
                    ("unit", n(u64::from(line.unit))),
                    (
                        "exact_amounts",
                        Json::List(line.exact_amounts.iter().copied().map(amount).collect()),
                    ),
                    (
                        "presented_amounts",
                        Json::List(line.presented_amounts.iter().copied().map(amount).collect()),
                    ),
                    (
                        "rounding_errors",
                        Json::List(line.rounding_errors.iter().copied().map(amount).collect()),
                    ),
                    ("is_residual_line", Json::Bool(line.is_residual_line)),
                ],
            ));
        }
    }
    checks
}

pub(super) fn functional_statement_checks(
    report: &crate::report::VerifiedFunctionalStatement,
) -> Vec<Check> {
    vec![Check::pass(
        "functional_statement_basis",
        "recomputation",
        vec![
            ("base_unit", n(u64::from(report.base_unit))),
            ("valuation_basis", s("retained-base-amounts")),
            (
                "valuation_laws",
                s(
                    "original SpotClose/PeriodAverage/SettlementCarryingBasis v1; exact inherited reversals",
                ),
            ),
            (
                "rounding",
                s(
                    "HalfEven; deterministic per-entity/unit residual; remaining carrying relief and exact final remainder",
                ),
            ),
            (
                "rate_visibility",
                s("complete signed ImportReceipt history through first use"),
            ),
            ("book_parameters_source", s(report.book_parameters_source)),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("external_rate_truth", s("not_judged")),
        ],
    )]
}

pub(super) fn functional_checks(
    report: &crate::report::VerifiedFunctionalTrialBalance,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "functional_basis",
        "recomputation",
        vec![
            ("base_unit", n(u64::from(report.base_unit))),
            ("effective_through", day(report.effective_through)),
            ("activity", Json::Bool(report.activity)),
            ("entries", n(report.entries)),
            ("watermark", report.watermark.map_or(Json::Null, n)),
            ("fold_digest", h(&report.fold_digest)),
            (
                "valuation_laws",
                s(
                    "original SpotClose/PeriodAverage/SettlementCarryingBasis v1; exact inherited reversals",
                ),
            ),
            (
                "rounding",
                s(
                    "HalfEven; deterministic per-entity/unit residual; remaining carrying relief and exact final remainder",
                ),
            ),
            (
                "rate_visibility",
                s("complete signed ImportReceipt history through first use"),
            ),
            ("book_parameters_source", s(report.book_parameters_source)),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("external_rate_truth", s("not_judged")),
        ],
    )];
    for (column, cells) in [("posted", &report.cells), ("pending", &report.pending)] {
        for cell in cells {
            let account = &report.accounts[&cell.account];
            checks.push(Check::pass(
                "functional_trial_balance_cell",
                "recomputation",
                vec![
                    ("column", s(column)),
                    ("account", s(format!("{:032x}", cell.account))),
                    ("code", s(&account.code)),
                    ("name", s(&account.name)),
                    ("account_type", n(u64::from(account.account_type))),
                    ("account_created_at", n(account.created_at)),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("entity", cell.entity.as_ref().map_or(Json::Null, s)),
                    ("debits", amount(cell.debits)),
                    ("credits", amount(cell.credits)),
                    ("entry_count", n(cell.entry_count)),
                ],
            ));
        }
    }
    checks
}

pub(super) fn equity_diff_checks(
    report: &crate::report::VerifiedEquityRollForwardDiff,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "equity_diff_parameters",
        "recomputation",
        vec![
            ("book", h(&report.before.book_id)),
            ("before", n(report.before.known_at)),
            ("after", n(report.after.known_at)),
            ("label", s(&report.before.label)),
            ("effective_from", day(Some(report.before.effective_from))),
            (
                "effective_through",
                day(Some(report.before.effective_through)),
            ),
            ("before_source_digest", h(&report.before_digest)),
            ("after_source_digest", h(&report.after_digest)),
            ("independent_request_matched", Json::Bool(true)),
            (
                "source_digest_basis",
                s("complete original v2 equity report, including movement and case citations"),
            ),
            ("economic_treatment_verified", Json::Bool(false)),
            ("approval_admission_verified", Json::Bool(false)),
        ],
    )];
    for unit in &report.units {
        for line in &unit.lines {
            checks.push(Check::pass(
                "equity_diff_line",
                "recomputation",
                vec![
                    ("unit", n(u64::from(unit.unit_id))),
                    ("code", s(line.code)),
                    ("before", amount(line.before)),
                    ("after", amount(line.after)),
                    ("delta", amount(line.delta)),
                ],
            ));
        }
    }
    for (side, source) in [("before", &report.before), ("after", &report.after)] {
        for mut check in equity_checks(source) {
            check.detail.insert(0, ("comparison_side", s(side)));
            checks.push(check);
        }
    }
    checks
}

pub(super) fn equity_checks(report: &crate::report::VerifiedEquityRollForward) -> Vec<Check> {
    let accounts =
        |ids: &[u128]| Json::List(ids.iter().map(|id| s(format!("{id:032x}"))).collect());
    let mut checks = vec![Check::pass(
        "equity_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("format_version", n(u64::from(report.format_version))),
            ("label", s(&report.label)),
            ("effective_from", day(Some(report.effective_from))),
            ("effective_through", day(Some(report.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("issuance_accounts", accounts(&report.issuance_accounts)),
            (
                "distribution_accounts",
                accounts(&report.distribution_accounts),
            ),
            ("amount_basis", s("native units; credit minus debit")),
            (
                "classification_basis",
                s(
                    "authenticated owner roles and recorded entry classes; v2 separates prior-period adjustments and cites their recorded case and period; economic treatment and approval not judged",
                ),
            ),
        ],
    )];
    for account in &report.accounts {
        checks.push(Check::pass(
            "equity_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "equity_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                (
                    "opening_contributed_equity",
                    amount(unit.opening_contributed_equity),
                ),
                (
                    "opening_unclosed_earnings",
                    amount(unit.opening_unclosed_earnings),
                ),
                ("opening_total_equity", amount(unit.opening_total_equity)),
                (
                    "prior_period_adjustments",
                    amount(unit.prior_period_adjustments),
                ),
                (
                    "opening_equity_as_adjusted",
                    amount(unit.opening_equity_as_adjusted),
                ),
                ("net_income", amount(unit.net_income)),
                ("issuances", amount(unit.issuances)),
                ("distributions", amount(unit.distributions)),
                (
                    "other_equity_movements",
                    amount(unit.other_equity_movements),
                ),
                ("closing_transfers_net", amount(unit.closing_transfers_net)),
                ("net_equity_change", amount(unit.net_equity_change)),
                (
                    "closing_contributed_equity",
                    amount(unit.closing_contributed_equity),
                ),
                (
                    "closing_unclosed_earnings",
                    amount(unit.closing_unclosed_earnings),
                ),
                ("closing_total_equity", amount(unit.closing_total_equity)),
                (
                    "equity_tie_out_residual",
                    amount(unit.equity_tie_out_residual),
                ),
            ],
        ));
    }
    for movement in &report.movements {
        checks.push(Check::pass(
            "equity_movement",
            "recomputation",
            vec![
                ("entry_digest", h(&movement.entry_digest)),
                ("leg_index", n(u64::from(movement.leg_index))),
                ("recorded_seq", n(movement.recorded_seq)),
                ("effective_day", day(Some(movement.effective_day))),
                ("class", n(u64::from(movement.class))),
                ("kind", s(movement.kind.name())),
                (
                    "case_ordinal",
                    movement
                        .case_ordinal
                        .map_or(Json::Null, |case| n(u64::from(case))),
                ),
                (
                    "relates_to",
                    movement
                        .relates_to
                        .as_ref()
                        .map_or(Json::Null, |(calendar, period)| {
                            Json::Obj(vec![("calendar", s(calendar)), ("code", s(period))])
                        }),
                ),
                ("account", s(format!("{:032x}", movement.account_id))),
                ("unit", n(u64::from(movement.unit_id))),
                ("debits", amount(movement.debits)),
                ("credits", amount(movement.credits)),
            ],
        ));
    }
    checks
}

pub(super) fn roll_forward_checks(report: &crate::report::VerifiedRollForward) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "roll_forward_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("label", s(&report.label)),
            ("effective_from", day(Some(report.effective_from))),
            ("effective_through", day(Some(report.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(
                    report
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
            ("amount_basis", s("native units; debit minus credit")),
            (
                "classification_basis",
                s(
                    "recorded entry class, numeric supersession reasons and Rule-origin version; rule execution not judged",
                ),
            ),
        ],
    )];
    for account in &report.accounts {
        checks.push(Check::pass(
            "roll_forward_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in report.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "roll_forward_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
            ],
        ));
    }
    for row in &report.rows {
        checks.push(Check::pass(
            "roll_forward_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", row.account_id))),
                ("unit", n(u64::from(row.unit_id))),
                ("opening", amount(row.opening)),
                (
                    "activity",
                    Json::List(row.activity.iter().copied().map(amount).collect()),
                ),
                ("net_change", amount(row.net_change)),
                ("closing", amount(row.closing)),
            ],
        ));
    }
    for movement in &report.movements {
        checks.push(Check::pass(
            "roll_forward_movement",
            "recomputation",
            vec![
                ("entry_digest", h(&movement.entry_digest)),
                ("leg_index", n(u64::from(movement.leg_index))),
                ("recorded_seq", n(movement.recorded_seq)),
                ("effective_day", day(Some(movement.effective_day))),
                ("account", s(format!("{:032x}", movement.account_id))),
                ("unit", n(u64::from(movement.unit_id))),
                ("class", n(u64::from(movement.bucket.class))),
                ("reason_code", s(&movement.bucket.reason_code)),
                (
                    "rule_digest",
                    movement
                        .bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("debits", amount(movement.debits)),
                ("credits", amount(movement.credits)),
            ],
        ));
    }
    checks
}

pub(super) fn general_ledger_checks(
    detail: &crate::report::VerifiedGeneralLedgerDetail,
) -> Vec<Check> {
    let ledger = &detail.ledger;
    let accounts: std::collections::BTreeMap<_, _> = ledger
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    let mut checks = vec![Check::pass(
        "general_ledger_detail",
        "recomputation",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&detail.source_certificate_digest),
            ),
            ("source_output_digest", h(&detail.source_output_digest)),
            ("detail_output_digest", h(&detail.output_digest)),
            ("output_format", s("fa:general-ledger:v1")),
            (
                "output_binding",
                s("deterministic_projection_of_verified_roll_forward"),
            ),
            (
                "running_order",
                s("account_unit_effective_recorded_entry_leg"),
            ),
            ("balance_basis", s("selected_prefix_effective_order")),
            ("sign_convention", s("debit_minus_credit")),
            ("accounting_basis", s("posted_native_units")),
            ("economic_truth", s("not_judged")),
            ("source_document_authenticity", s("not_judged")),
            ("accounts", n(ledger.accounts.len() as u64)),
            ("cells", n(ledger.cells.len() as u64)),
            ("lines", n(ledger.lines.len() as u64)),
            (
                "units",
                Json::List(
                    ledger
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
        ],
    )];
    for (index, cell) in ledger.cells.iter().enumerate() {
        let account = accounts.get(&cell.account_id);
        checks.push(Check::pass(
            "general_ledger_cell",
            "recomputation",
            vec![
                ("cell_index", n(index as u64)),
                ("account_id", s(format!("{:032x}", cell.account_id))),
                (
                    "code",
                    account.map_or(Json::Null, |account| s(&account.code)),
                ),
                (
                    "name",
                    account.map_or(Json::Null, |account| s(&account.name)),
                ),
                (
                    "account_type",
                    account.map_or(Json::Null, |account| n(u64::from(account.account_type))),
                ),
                (
                    "is_leaf",
                    account.map_or(Json::Null, |account| Json::Bool(account.is_leaf)),
                ),
                ("unit_id", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    for (index, line) in ledger.lines.iter().enumerate() {
        // The projector constructs these indices from the complete verified
        // source; they never come directly from an untrusted detail payload.
        let cell = &ledger.cells[line.cell_index as usize];
        let bucket = &ledger.buckets[line.bucket_index as usize];
        checks.push(Check::pass(
            "general_ledger_line",
            "recomputation",
            vec![
                ("line_index", n(index as u64)),
                ("cell_index", n(u64::from(line.cell_index))),
                ("account_id", s(format!("{:032x}", cell.account_id))),
                ("unit_id", n(u64::from(cell.unit_id))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket_index", n(u64::from(line.bucket_index))),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
            ],
        ));
    }
    checks
}

fn cash_activity(activity: crate::report::CashFlowActivity) -> &'static str {
    use crate::report::CashFlowActivity;
    match activity {
        CashFlowActivity::Operating => "operating",
        CashFlowActivity::Investing => "investing",
        CashFlowActivity::Financing => "financing",
        CashFlowActivity::ExchangeEffect => "exchange_effect",
        CashFlowActivity::InternalTransfer => "internal_transfer",
    }
}

pub(super) fn cash_basis(basis: crate::report::CashFlowDecisionBasis) -> &'static str {
    use crate::report::CashFlowDecisionBasis;
    match basis {
        CashFlowDecisionBasis::AccountRules => "account_rules",
        CashFlowDecisionBasis::ExplicitOverride => "explicit_override",
        CashFlowDecisionBasis::InternalTransfer => "internal_transfer",
        CashFlowDecisionBasis::CounterLegs => "counter_legs",
    }
}

fn cash_section(section: crate::report::CashFlowSection) -> Json {
    Json::Obj(vec![
        ("inflows", amount(section.inflows)),
        ("outflows", amount(section.outflows)),
        ("net", amount(section.net)),
    ])
}

pub(super) fn indirect_cash_flow_checks(
    report: &crate::report::VerifiedIndirectCashFlow,
) -> Vec<Check> {
    use crate::report::{AdjustmentCategory, AdjustmentSign, VerifiedCashFlowBasis};
    let (kind, mut source) = match &report.cash {
        VerifiedCashFlowBasis::Explicit(cash) => ("explicit", cash_flow_checks(cash)),
        VerifiedCashFlowBasis::Policy(cash) => ("policy", cash_flow_checks(cash)),
        VerifiedCashFlowBasis::Split(cash) => ("split", split_cash_flow_checks(cash)),
        VerifiedCashFlowBasis::DividedPolicy(cash) => ("policy", split_cash_flow_checks(cash)),
    };
    let mut checks = vec![Check::pass(
        "indirect_cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("definition", s(&report.definition.name)),
            ("cash_basis", s(kind)),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "source_scope",
                s("whole-book native earnings and non-cash monetary leaf detail"),
            ),
            ("adjustment_selection", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    checks.append(&mut source);
    checks.extend(statement_checks(&report.income, "authenticated-registry"));
    for adjustment in &report.definition.adjustments {
        checks.push(Check::pass(
            "indirect_cash_flow_adjustment",
            "authenticated_parameters",
            vec![
                ("entry_digest", h(&adjustment.entry_digest)),
                ("leg_index", n(u64::from(adjustment.leg_index))),
                (
                    "category",
                    s(match adjustment.category {
                        AdjustmentCategory::NonCash => "non_cash",
                        AdjustmentCategory::WorkingCapital => "working_capital",
                        AdjustmentCategory::NonOperating => "non_operating",
                    }),
                ),
                (
                    "sign",
                    s(match adjustment.sign {
                        AdjustmentSign::DebitMinusCredit => "debit_minus_credit",
                        AdjustmentSign::CreditMinusDebit => "credit_minus_debit",
                    }),
                ),
                ("reason", s(&adjustment.reason)),
            ],
        ));
    }
    if let Some(detail) = &report.non_cash_source {
        checks.push(Check::pass(
            "indirect_non_cash_source",
            "recomputation",
            vec![
                ("book", h(&detail.book_id)),
                ("known_at", n(detail.known_at)),
                ("label", s(&detail.label)),
                ("effective_from", day(Some(detail.effective_from))),
                ("effective_through", day(Some(detail.effective_through))),
                (
                    "units",
                    Json::List(detail.units.iter().map(|&u| n(u64::from(u))).collect()),
                ),
            ],
        ));
        for account in &detail.accounts {
            checks.push(Check::pass(
                "indirect_non_cash_account",
                "authenticated_metadata",
                vec![
                    ("account", s(format!("{:032x}", account.id))),
                    ("code", s(&account.code)),
                    ("name", s(&account.name)),
                    ("account_type", n(u64::from(account.account_type))),
                    ("is_leaf", Json::Bool(account.is_leaf)),
                ],
            ));
        }
        for (index, bucket) in detail.buckets.iter().enumerate() {
            checks.push(Check::pass(
                "indirect_non_cash_bucket",
                "recomputation",
                vec![
                    ("bucket", n(index as u64)),
                    ("class", n(u64::from(bucket.class))),
                    ("reason_code", s(&bucket.reason_code)),
                    (
                        "rule_digest",
                        bucket.rule_digest.as_ref().map_or(Json::Null, |d| h(d)),
                    ),
                ],
            ));
        }
        for (index, cell) in detail.cells.iter().enumerate() {
            checks.push(Check::pass(
                "indirect_non_cash_cell",
                "recomputation",
                vec![
                    ("cell", n(index as u64)),
                    ("account", s(format!("{:032x}", cell.account_id))),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("opening", amount(cell.opening)),
                    ("debits", amount(cell.debits)),
                    ("credits", amount(cell.credits)),
                    ("net_change", amount(cell.net_change)),
                    ("closing", amount(cell.closing)),
                    ("line_start", n(u64::from(cell.line_start))),
                    ("line_end", n(u64::from(cell.line_end))),
                ],
            ));
        }
        for line in &detail.lines {
            checks.push(Check::pass(
                "indirect_non_cash_movement",
                "recomputation",
                vec![
                    ("cell", n(u64::from(line.cell_index))),
                    ("entry_digest", h(&line.entry_digest)),
                    ("leg_index", n(u64::from(line.leg_index))),
                    ("recorded_seq", n(line.recorded_seq)),
                    ("effective_day", day(Some(line.effective_day))),
                    ("bucket", n(u64::from(line.bucket_index))),
                    ("debits", amount(line.debits)),
                    ("credits", amount(line.credits)),
                    ("running_balance", amount(line.running_balance)),
                ],
            ));
        }
    }
    for c in &report.contributions {
        checks.push(Check::pass(
            "indirect_cash_flow_contribution",
            "recomputation",
            vec![
                ("entry_digest", h(&c.entry_digest)),
                ("leg_index", n(u64::from(c.leg_index))),
                ("account", s(format!("{:032x}", c.account_id))),
                ("unit", n(u64::from(c.unit_id))),
                ("amount", amount(c.amount)),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "indirect_cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("net_income", amount(unit.net_income)),
                ("non_cash", amount(unit.non_cash)),
                ("working_capital", amount(unit.working_capital)),
                ("non_operating", amount(unit.non_operating)),
                ("operating", amount(unit.operating)),
                ("direct_operating", amount(unit.direct_operating)),
                ("operating_residual", amount(unit.operating_residual)),
                ("opening", amount(unit.opening)),
                ("investing", amount(unit.investing)),
                ("financing", amount(unit.financing)),
                ("exchange_effects", amount(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    checks
}

pub(super) fn split_cash_flow_checks(report: &crate::report::VerifiedSplitCashFlow) -> Vec<Check> {
    let ledger = &report.ledger;
    let mut checks = vec![Check::pass(
        "split_cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("definition", s(&report.definition.name)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(ledger.units.iter().map(|&u| n(u64::from(u))).collect()),
            ),
            (
                "cash_accounts",
                Json::List(
                    report
                        .definition
                        .cash_accounts
                        .iter()
                        .map(|id| s(format!("{id:032x}")))
                        .collect(),
                ),
            ),
            (
                "amount_basis",
                s("positive portions in the original cash leg's native unit and direction"),
            ),
            (
                "gross_basis",
                s("net only within original entry, native unit and activity section"),
            ),
            (
                "running_balance_basis",
                s("effective-day order, then recorded sequence and original leg citation"),
            ),
            ("economic_classification", s("not_judged")),
            ("cash_equivalence", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    for account in &ledger.accounts {
        checks.push(Check::pass(
            "split_cash_flow_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in ledger.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "split_cash_flow_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("rule_execution", s("not_judged")),
            ],
        ));
    }
    for (index, cell) in ledger.cells.iter().enumerate() {
        checks.push(Check::pass(
            "split_cash_flow_cell",
            "recomputation",
            vec![
                ("cell", n(index as u64)),
                ("account", s(format!("{:032x}", cell.account_id))),
                ("unit", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    let splits: std::collections::BTreeMap<_, _> = report
        .definition
        .splits
        .iter()
        .map(|split| ((split.entry_digest, split.leg_index), split))
        .collect();
    for line in &ledger.lines {
        let split = splits.get(&(line.entry_digest, line.leg_index));
        checks.push(Check::pass(
            "split_cash_flow_movement",
            "recomputation",
            vec![
                ("cell", n(u64::from(line.cell_index))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket", n(u64::from(line.bucket_index))),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
                ("reason", split.map_or(Json::Null, |split| s(&split.reason))),
                (
                    "portions",
                    Json::List(
                        split
                            .into_iter()
                            .flat_map(|split| &split.portions)
                            .map(|portion| {
                                Json::Obj(vec![
                                    ("activity", s(cash_activity(portion.activity))),
                                    ("amount", amount(portion.amount)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "split_cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("opening", amount(unit.opening)),
                ("operating", cash_section(unit.operating)),
                ("investing", cash_section(unit.investing)),
                ("financing", cash_section(unit.financing)),
                ("exchange_effects", cash_section(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    if let Some(verified) = &report.policy {
        checks.extend(cash_policy_checks(verified));
    }
    checks
}

/// The policy behind whole legs or portions, and its decision for each.
fn cash_policy_checks(verified: &crate::report::VerifiedCashFlowPolicy) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "cash_flow_policy",
        "authenticated_parameters",
        vec![
            (
                "source_certificate_digest",
                h(&verified.source_certificate_digest),
            ),
            ("name", s(&verified.policy.name)),
            (
                "cash_accounts",
                Json::List(
                    verified
                        .policy
                        .cash_accounts
                        .iter()
                        .map(|id| s(format!("{id:032x}")))
                        .collect(),
                ),
            ),
            (
                "decision_basis",
                s(
                    "every original nonzero counterpart in the same entry and native unit, plus explicit overrides",
                ),
            ),
            ("policy_approval", s("not_judged")),
        ],
    )];
    for rule in &verified.policy.account_rules {
        checks.push(Check::pass(
            "cash_flow_rule",
            "authenticated_parameters",
            vec![
                ("account", s(format!("{:032x}", rule.account_id))),
                ("activity", s(cash_activity(rule.activity))),
                ("historical_account", s("existing monetary leaf")),
            ],
        ));
    }
    for assignment in &verified.policy.overrides {
        checks.push(Check::pass(
            "cash_flow_override",
            "authenticated_parameters",
            vec![
                ("entry_digest", h(&assignment.entry_digest)),
                ("leg_index", n(u64::from(assignment.leg_index))),
                ("activity", s(cash_activity(assignment.activity))),
            ],
        ));
    }
    for decision in &verified.decisions {
        checks.push(Check::pass(
            "cash_flow_decision",
            "recomputation",
            vec![
                ("entry_digest", h(&decision.entry_digest)),
                ("leg_index", n(u64::from(decision.leg_index))),
                ("activity", s(cash_activity(decision.activity))),
                ("basis", s(cash_basis(decision.basis))),
            ],
        ));
    }
    checks
}

pub(super) fn cash_flow_checks(report: &crate::report::VerifiedCashFlow) -> Vec<Check> {
    let ledger = &report.ledger;
    let mut checks = vec![Check::pass(
        "cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("definition", s(&report.definition.name)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(
                    ledger
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
            (
                "cash_accounts",
                Json::List(
                    report
                        .definition
                        .cash_accounts
                        .iter()
                        .map(|id| s(format!("{id:032x}")))
                        .collect(),
                ),
            ),
            (
                "amount_basis",
                s("registered native units; debit minus credit; no cross-unit conversion"),
            ),
            (
                "gross_basis",
                s("net only within original entry, native unit and activity section"),
            ),
            (
                "running_balance_basis",
                s("effective-day order, then recorded sequence and original leg citation"),
            ),
            ("economic_classification", s("not_judged")),
            ("cash_equivalence", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    for account in &ledger.accounts {
        checks.push(Check::pass(
            "cash_flow_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in ledger.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "cash_flow_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("rule_execution", s("not_judged")),
            ],
        ));
    }
    for (index, cell) in ledger.cells.iter().enumerate() {
        checks.push(Check::pass(
            "cash_flow_cell",
            "recomputation",
            vec![
                ("cell", n(index as u64)),
                ("account", s(format!("{:032x}", cell.account_id))),
                ("unit", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    let activities: std::collections::BTreeMap<_, _> = report
        .definition
        .assignments
        .iter()
        .map(|assignment| {
            (
                (assignment.entry_digest, assignment.leg_index),
                assignment.activity,
            )
        })
        .collect();
    for line in &ledger.lines {
        checks.push(Check::pass(
            "cash_flow_movement",
            "recomputation",
            vec![
                ("cell", n(u64::from(line.cell_index))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket", n(u64::from(line.bucket_index))),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
                (
                    "activity",
                    activities
                        .get(&(line.entry_digest, line.leg_index))
                        .map_or(Json::Null, |&activity| s(cash_activity(activity))),
                ),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("opening", amount(unit.opening)),
                ("operating", cash_section(unit.operating)),
                ("investing", cash_section(unit.investing)),
                ("financing", cash_section(unit.financing)),
                ("exchange_effects", cash_section(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    if let Some(verified) = &report.policy {
        checks.extend(cash_policy_checks(verified));
    }
    checks
}

pub(super) fn statement_trace_mode(trace: &crate::report::VerifiedStatementTrace) -> &'static str {
    match (trace.summary.custom.is_some(), trace.summary.valuation) {
        (false, crate::report::StatementDiffValuation::Native) => "statement_trace",
        (true, crate::report::StatementDiffValuation::Native) => "custom_statement_trace",
        (false, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_statement_trace"
        }
        (true, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_custom_statement_trace"
        }
    }
}

pub(super) fn statement_trace_checks(
    trace: &crate::report::VerifiedStatementTrace,
    unit_universe_source: &str,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "statement_trace_parameters",
        "recomputation",
        vec![
            ("before_known_at", n(trace.summary.before_known_at)),
            ("after_known_at", n(trace.summary.after_known_at)),
            ("publications", n(trace.publications.len() as u64)),
            (
                "coverage",
                s("every consecutive publication, including zero-effect publications"),
            ),
            (
                "attribution",
                s("atomic publication; entry links do not assign per-entry monetary effects"),
            ),
            ("case_approval", s("not_judged")),
            ("statement_issuance", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    checks.extend(statement_diff_checks(&trace.summary, unit_universe_source));
    if trace.summary.custom.is_some() {
        checks.push(Check::pass(
            "custom_statement_trace_basis",
            "recomputation",
            vec![
                (
                    "selection",
                    s("same original definition, activation, periods, comparatives and presentation at every frontier"),
                ),
                ("deltas", s("exact unrounded statement amounts")),
                (
                    "source_presentations",
                    s("independently recomputed at every consecutive source frontier"),
                ),
                (
                    "source_commitments",
                    s("complete independently reconstructed exact statements"),
                ),
                ("human_activation_admission", s("not_judged")),
            ],
        ));
    }
    if let crate::report::StatementDiffValuation::Functional {
        base_unit,
        book_parameters_source,
    } = trace.summary.valuation
    {
        checks.push(Check::pass(
            "functional_statement_trace_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "historical_rate_closure",
                    s("exact Rate subset at every consecutive source frontier"),
                ),
                (
                    "rate_visibility",
                    s("authenticated import history at or before first use"),
                ),
                ("book_parameters_source", s(book_parameters_source)),
                ("genesis_registration", s("not_judged")),
                ("registry_activation", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
                ("case_admission", s("not_judged")),
            ],
        ));
    }
    for publication in &trace.publications {
        checks.push(Check::pass(
            "statement_trace_publication",
            "recomputation",
            vec![
                ("recorded_at", n(publication.recorded_at)),
                ("before_source_digest", h(&publication.before_source_digest)),
                ("after_source_digest", h(&publication.after_source_digest)),
                ("entries", n(publication.entries.len() as u64)),
                ("line_changes", n(publication.changes.len() as u64)),
                (
                    "mapping_changes",
                    n(publication.mapping_changes.len() as u64),
                ),
                (
                    "unchanged",
                    Json::Bool(
                        publication.changes.is_empty() && publication.mapping_changes.is_empty(),
                    ),
                ),
            ],
        ));
        for entry in &publication.entries {
            checks.push(Check::pass(
                "statement_trace_entry",
                "authenticated_journal",
                vec![
                    ("publication", n(publication.recorded_at)),
                    (
                        "event",
                        s(match entry.event {
                            crate::report::VerifiedStatementEntryEvent::Recorded => "recorded",
                            crate::report::VerifiedStatementEntryEvent::BecameVisible => {
                                "became_visible"
                            }
                        }),
                    ),
                    ("entry", s(format!("{:032x}", entry.entry))),
                    ("digest", h(&entry.digest)),
                    ("class", n(u64::from(entry.class))),
                    ("recorded_at", n(entry.recorded_at)),
                    ("posting_date", day(entry.posting_date)),
                    ("principal", s(format!("{:032x}", entry.principal))),
                    (
                        "migration_run",
                        entry
                            .migration_run
                            .map_or(Json::Null, |run| s(format!("{run:032x}"))),
                    ),
                    (
                        "references",
                        Json::List(
                            entry
                                .references
                                .iter()
                                .map(|(vid, digest)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{vid:032x}"))),
                                        ("digest", h(digest)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ],
            ));
        }
        for line in &publication.changes {
            let amounts = |values: &[i128]| {
                Json::List(values.iter().map(|amount| s(amount.to_string())).collect())
            };
            checks.push(Check::pass(
                "statement_trace_line",
                "recomputation",
                vec![
                    ("recorded_at", n(publication.recorded_at)),
                    ("code", s(&line.code)),
                    ("label", s(&line.label)),
                    ("unit", n(u64::from(line.unit))),
                    ("before", amounts(&line.before)),
                    ("after", amounts(&line.after)),
                    ("delta", amounts(&line.delta)),
                ],
            ));
        }
        for change in &publication.mapping_changes {
            let mapping = |value: &crate::report::StatementMapping| {
                Json::Obj(vec![
                    ("account", s(format!("{:032x}", value.account))),
                    ("code", s(&value.code)),
                    ("name", s(&value.name)),
                    ("account_type", n(u64::from(value.account_type))),
                    ("is_leaf", Json::Bool(value.is_leaf)),
                    ("line_code", s(&value.line_code)),
                ])
            };
            checks.push(Check::pass(
                "statement_trace_mapping",
                "recomputation",
                vec![
                    ("recorded_at", n(publication.recorded_at)),
                    ("account", s(format!("{:032x}", change.account))),
                    ("before", change.before.as_ref().map_or(Json::Null, mapping)),
                    ("after", change.after.as_ref().map_or(Json::Null, mapping)),
                ],
            ));
        }
    }
    checks
}

pub(super) fn statement_diff_mode(
    comparison: &crate::report::VerifiedStatementDiff,
) -> &'static str {
    match (comparison.custom.is_some(), comparison.valuation) {
        (false, crate::report::StatementDiffValuation::Native) => "statement_diff",
        (true, crate::report::StatementDiffValuation::Native) => "custom_statement_diff",
        (false, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_statement_diff"
        }
        (true, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_custom_statement_diff"
        }
    }
}

pub(super) fn statement_diff_checks(
    comparison: &crate::report::VerifiedStatementDiff,
    unit_universe_source: &str,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "statement_diff_parameters",
        "recomputation",
        vec![
            ("before_known_at", n(comparison.before_known_at)),
            ("after_known_at", n(comparison.after_known_at)),
            ("before_digest", h(&comparison.before_digest)),
            ("after_digest", h(&comparison.after_digest)),
            (
                "mapping_changes",
                n(comparison.mapping_changes.len() as u64),
            ),
            ("case_approval", s("not_judged")),
            ("statement_issuance", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    if let Some(custom) = &comparison.custom {
        checks.extend(custom_activation_checks(
            &custom.activation,
            &comparison.before.definition_digest,
        ));
        checks.push(Check::pass(
            "custom_statement_diff_basis",
            "recomputation",
            vec![
                (
                    "selection",
                    s("same exact definition, activation, periods, comparatives and presentation"),
                ),
                ("deltas", s("exact unrounded statement amounts")),
                (
                    "source_commitments",
                    s("complete independently reconstructed exact statements"),
                ),
                (
                    "source_presentations",
                    s("independently recomputed at both original frontiers"),
                ),
            ],
        ));
        for (side, presented) in [
            ("before", custom.before_presented.as_ref()),
            ("after", custom.after_presented.as_ref()),
        ] {
            for mut check in custom_presentation_checks(presented) {
                check.detail.insert(0, ("side", s(side)));
                checks.push(check);
            }
        }
    }
    if let crate::report::StatementDiffValuation::Functional {
        base_unit,
        book_parameters_source,
    } = comparison.valuation
    {
        checks.push(Check::pass(
            "functional_statement_diff_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "historical_rate_closure",
                    s("exact Rate documents referenced by authenticated entries at each original frontier"),
                ),
                (
                    "rate_visibility",
                    s("original signed ImportReceipt history through first use at each frontier"),
                ),
                ("book_parameters_source", s(book_parameters_source)),
                ("genesis_registration", s("not_judged")),
                ("registry_activation", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
                ("case_admission", s("not_judged")),
            ],
        ));
    }
    for (side, statement) in [("before", &comparison.before), ("after", &comparison.after)] {
        for mut check in statement_checks(statement, unit_universe_source) {
            check.detail.insert(0, ("side", s(side)));
            checks.push(check);
        }
    }
    for line in &comparison.lines {
        let amounts = |values: &[i128]| {
            Json::List(values.iter().map(|amount| s(amount.to_string())).collect())
        };
        checks.push(Check::pass(
            "statement_diff_line",
            "recomputation",
            vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", n(u64::from(line.unit))),
                ("before", amounts(&line.before)),
                ("after", amounts(&line.after)),
                ("delta", amounts(&line.delta)),
            ],
        ));
    }
    for change in &comparison.mapping_changes {
        let mapping = |value: &crate::report::StatementMapping| {
            Json::Obj(vec![
                ("account", s(format!("{:032x}", value.account))),
                ("code", s(&value.code)),
                ("name", s(&value.name)),
                ("account_type", n(u64::from(value.account_type))),
                ("is_leaf", Json::Bool(value.is_leaf)),
                ("line_code", s(&value.line_code)),
            ])
        };
        checks.push(Check::pass(
            "statement_diff_mapping",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", change.account))),
                ("before", change.before.as_ref().map_or(Json::Null, mapping)),
                ("after", change.after.as_ref().map_or(Json::Null, mapping)),
            ],
        ));
    }
    checks
}

pub(super) fn statement_checks(
    statement: &crate::report::VerifiedStatement,
    unit_universe_source: &str,
) -> Vec<Check> {
    let authenticated_registry = unit_universe_source == "authenticated-registry";
    let mut checks = vec![Check::pass(
        "statement_parameters",
        if authenticated_registry {
            "authenticated_parameters"
        } else {
            "recipient_selected_units"
        },
        vec![
            ("definition", s(&statement.definition_name)),
            ("definition_digest", h(&statement.definition_digest)),
            ("kind", s(statement.kind)),
            ("unit_universe_source", s(unit_universe_source)),
            (
                "units",
                Json::List(
                    statement
                        .units
                        .iter()
                        .map(|unit| n(u64::from(*unit)))
                        .collect(),
                ),
            ),
            (
                "unit_registration",
                s(if authenticated_registry {
                    "canonical registry closure bound to a trusted certificate pin or signed receipt; journaled activation not verified"
                } else {
                    "not authenticated by the checkpoint prefix"
                }),
            ),
            ("unit_labels", s("not verified")),
            (
                "definition_authority",
                s(if authenticated_registry {
                    "bound to a recipient-selected certificate digest or signed production receipt"
                } else {
                    "report parameter; independent approval is not established"
                }),
            ),
        ],
    )];
    checks.push(Check::pass(
        "statement_definition",
        "recomputation",
        vec![
            ("name", s(&statement.definition_name)),
            ("version", n(u64::from(statement.definition_version))),
            ("definition_digest", h(&statement.definition_digest)),
            ("mapped_accounts", n(statement.mappings.len() as u64)),
        ],
    ));
    for column in &statement.columns {
        checks.push(Check::pass(
            "statement_column",
            "recomputation",
            vec![
                ("label", s(&column.label)),
                (
                    "periods",
                    Json::List(column.periods.iter().map(s).collect()),
                ),
                ("effective_from", day(column.effective_from)),
                ("effective_through", day(Some(column.effective_through))),
            ],
        ));
    }
    for line in &statement.lines {
        checks.push(Check::pass(
            "statement_line",
            "recomputation",
            vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", n(u64::from(line.unit))),
                (
                    "amounts",
                    Json::List(
                        line.amounts
                            .iter()
                            .map(|amount| s(amount.to_string()))
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    checks
}
