//! Open-items, aging, portfolio, lot, and reconciliation verification checks.

use super::*;

pub(super) fn open_items_checks(report: &crate::report::VerifiedOpenItems) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "open_items_parameters",
        "authenticated_parameters",
        vec![
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            ("unit_universe_source", s("authenticated-registry")),
            (
                "application_history",
                s("complete; reversed applications retained"),
            ),
            ("amount_basis", s("native units")),
        ],
    )];
    for account in report.accounts.values() {
        checks.push(account_check("open_item_account", account));
    }
    for item in &report.items {
        checks.push(Check::pass(
            "open_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("open", s(item.open.to_string())),
                ("applications", n(item.applications.len() as u64)),
            ],
        ));
        for application in &item.applications {
            checks.push(Check::pass(
                "open_item_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    checks
}

pub(super) fn portfolio_checks(report: &crate::report::VerifiedAgingPortfolio) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "aging_portfolio",
        "recomputation",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "scope",
                s(match &report.scope {
                    crate::report::AgingPortfolioScope::AllPosting => "all-posting",
                    crate::report::AgingPortfolioScope::Selected(_) => "selected",
                }),
            ),
            ("selected_accounts", n(report.accounts.len() as u64)),
            (
                "uncovered_accounts",
                n(report.uncovered_accounts.len() as u64),
            ),
            ("complete", Json::Bool(report.is_complete())),
            ("reconciled", Json::Bool(report.is_reconciled())),
            (
                "complete_and_reconciled",
                Json::Bool(report.is_complete_and_reconciled()),
            ),
            (
                "has_pending_reservations",
                Json::Bool(report.has_pending_reservations()),
            ),
            (
                "buckets",
                Json::List(
                    report
                        .upper_bounds
                        .iter()
                        .map(|value| n(u64::from(*value)))
                        .collect(),
                ),
            ),
            (
                "aging_certificate_digest",
                h(&report.aging_certificate_digest),
            ),
            (
                "control_certificate_digest",
                h(&report.control_certificate_digest),
            ),
            (
                "comparison",
                s("posted debit net minus open debit net, separately per account and native unit"),
            ),
            ("external_subledger", s("not judged")),
        ],
    )];
    for account in &report.accounts {
        checks.push(account_check(
            "aging_portfolio_selected_account",
            &account.account,
        ));
        for row in &account.rows {
            checks.push(Check::pass(
                "aging_portfolio_row",
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", account.account.account))),
                    ("unit", n(u64::from(row.unit_id))),
                    ("posted_debits", s(row.posted_debits.to_string())),
                    ("posted_credits", s(row.posted_credits.to_string())),
                    ("pending_debits", s(row.pending_debits.to_string())),
                    ("pending_credits", s(row.pending_credits.to_string())),
                    ("open_debits", s(row.open_debits.to_string())),
                    ("open_credits", s(row.open_credits.to_string())),
                    ("open_item_count", n(row.open_item_count)),
                    ("posted_net", s(row.posted_net.to_string())),
                    ("open_net", s(row.open_net.to_string())),
                    ("difference", s(row.difference.to_string())),
                    ("reconciled", Json::Bool(row.difference == 0)),
                ],
            ));
        }
    }
    for account in &report.uncovered_accounts {
        checks.push(account_check("aging_portfolio_uncovered_account", account));
    }
    checks
}

pub(super) fn reconciliation_checks(
    report: &crate::report::VerifiedAgingReconciliation,
) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "aging_reconciliation",
            "recomputation",
            vec![
                ("book", h(&report.book_id)),
                ("known_at", n(report.known_at)),
                ("effective_through", day(Some(report.effective_through))),
                ("account", s(format!("{:032x}", report.account.account))),
                ("reconciled", Json::Bool(report.is_reconciled())),
                ("units", n(report.rows.len() as u64)),
                (
                    "aging_certificate_digest",
                    h(&report.aging_certificate_digest),
                ),
                (
                    "control_certificate_digest",
                    h(&report.control_certificate_digest),
                ),
                (
                    "scope",
                    s("selected-account consistency at one recorded prefix and effective cutoff"),
                ),
                (
                    "comparison",
                    s("posted debit net minus open debit net, separately per native unit"),
                ),
                (
                    "pending",
                    s("reported separately; excluded from the comparison"),
                ),
                ("external_subledger", s("not judged")),
            ],
        ),
        account_check("aging_reconciliation_account", &report.account),
    ];
    for row in &report.rows {
        checks.push(Check::pass(
            "aging_reconciliation_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", report.account.account))),
                ("unit", n(u64::from(row.unit_id))),
                ("posted_debits", s(row.posted_debits.to_string())),
                ("posted_credits", s(row.posted_credits.to_string())),
                ("pending_debits", s(row.pending_debits.to_string())),
                ("pending_credits", s(row.pending_credits.to_string())),
                ("open_debits", s(row.open_debits.to_string())),
                ("open_credits", s(row.open_credits.to_string())),
                ("open_item_count", n(row.open_item_count)),
                ("posted_net", s(row.posted_net.to_string())),
                ("open_net", s(row.open_net.to_string())),
                ("difference", s(row.difference.to_string())),
                ("reconciled", Json::Bool(row.difference == 0)),
            ],
        ));
    }
    checks
}

pub(super) fn due_date_reconciliation_checks(
    report: &crate::report::VerifiedDueDateAgingReconciliation,
) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "due_date_aging_reconciliation",
            "recomputation",
            vec![
                ("book", h(&report.book_id)),
                ("known_at", n(report.known_at)),
                ("effective_through", day(Some(report.effective_through))),
                ("account", s(format!("{:032x}", report.account.account))),
                ("reconciled", Json::Bool(report.is_reconciled())),
                ("units", n(report.rows.len() as u64)),
                (
                    "aging_certificate_digest",
                    h(&report.aging_certificate_digest),
                ),
                (
                    "control_certificate_digest",
                    h(&report.control_certificate_digest),
                ),
                (
                    "scope",
                    s("selected-account consistency at one recorded prefix and effective cutoff"),
                ),
                (
                    "comparison",
                    s(
                        "posted debit net minus scheduled and unscheduled open debit net, separately per native unit",
                    ),
                ),
                (
                    "open_item_count",
                    s("distinct original entry and leg identities; not installment parts"),
                ),
                (
                    "pending",
                    s("reported separately; excluded from the comparison"),
                ),
                ("external_subledger", s("not judged")),
            ],
        ),
        account_check("due_date_aging_reconciliation_account", &report.account),
    ];
    for row in &report.rows {
        checks.push(Check::pass(
            "due_date_aging_reconciliation_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", report.account.account))),
                ("unit", n(u64::from(row.unit_id))),
                ("posted_debits", s(row.posted_debits.to_string())),
                ("posted_credits", s(row.posted_credits.to_string())),
                ("pending_debits", s(row.pending_debits.to_string())),
                ("pending_credits", s(row.pending_credits.to_string())),
                ("open_debits", s(row.open_debits.to_string())),
                ("open_credits", s(row.open_credits.to_string())),
                ("open_item_count", n(row.open_item_count)),
                ("posted_net", s(row.posted_net.to_string())),
                ("open_net", s(row.open_net.to_string())),
                ("difference", s(row.difference.to_string())),
                ("reconciled", Json::Bool(row.difference == 0)),
            ],
        ));
    }
    checks
}

pub(super) fn lots_checks(report: &crate::report::VerifiedLots) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "lots_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(report.effective_through)),
            ("account", s(format!("{:032x}", report.account))),
            ("account_code", s(&report.account_code)),
            ("account_name", s(&report.account_name)),
            ("base_unit", n(u64::from(report.base_unit))),
            ("base_unit_source", s("recipient_expectation")),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("lots", n(report.lots.len() as u64)),
            (
                "reliefs",
                n(report
                    .lots
                    .iter()
                    .map(|lot| lot.relieves.len() as u64)
                    .sum()),
            ),
            (
                "selection",
                s(
                    "complete account history; effective cutoff before settlement and reversal netting",
                ),
            ),
            (
                "acquisition_pairing",
                s(if report.dimensioned {
                    "quantity and base-cost debits paired by ordinal within each complete dimension set"
                } else {
                    "one native quantity debit and one base-cost debit per acquisition"
                }),
            ),
            ("cost_flow_law_admission", s("not_judged")),
            ("book_genesis", s("not_judged")),
            (
                "producer_authorization",
                s("not_judged; saved capability bytes grant no current authority"),
            ),
        ],
    )];
    if report.dimensioned {
        checks[0].detail.push(("dimensioned", Json::Bool(true)));
        checks[0]
            .detail
            .push(("dimension_partition", s("exact_complete_set")));
    }
    for lot in &report.lots {
        let mut row = Check::pass(
            "lot_row",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", lot.entry))),
                ("entry_digest", h(&lot.entry_digest)),
                ("quantity_ordinal", n(u64::from(lot.qty_ordinal))),
                ("cost_ordinal", n(u64::from(lot.cost_ordinal))),
                ("account", s(format!("{:032x}", lot.account))),
                ("side", s(if lot.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(lot.effective_date))),
                ("recorded_at", n(lot.recorded_at)),
                ("quantity_unit", n(u64::from(lot.original_quantity.unit))),
                (
                    "original_quantity",
                    s(lot.original_quantity.mantissa.to_string()),
                ),
                (
                    "relieved_quantity",
                    s(lot.relieved_quantity.mantissa.to_string()),
                ),
                ("open_quantity", s(lot.open_quantity.mantissa.to_string())),
                ("cost_unit", n(u64::from(lot.original_cost.unit))),
                ("original_cost", s(lot.original_cost.mantissa.to_string())),
                ("relieved_cost", s(lot.relieved_cost.mantissa.to_string())),
                ("open_cost", s(lot.open_cost.mantissa.to_string())),
                ("reliefs", n(lot.relieves.len() as u64)),
            ],
        );
        if report.dimensioned {
            row.detail.push((
                "dimensions",
                Json::List(
                    lot.dimensions
                        .iter()
                        .map(|(kind, value)| {
                            Json::Obj(vec![
                                ("kind", n(u64::from(*kind))),
                                ("value", s(format!("{value:032x}"))),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        checks.push(row);
        for relief in &lot.relieves {
            checks.push(Check::pass(
                "lot_relief",
                "recomputation",
                vec![
                    ("acquisition_entry", s(format!("{:032x}", lot.entry))),
                    (
                        "disposal_entry",
                        s(format!("{:032x}", relief.disposal_entry)),
                    ),
                    (
                        "quantity_ordinal",
                        relief
                            .qty_ordinal
                            .map_or(Json::Null, |ordinal| n(u64::from(ordinal))),
                    ),
                    (
                        "cost_ordinal",
                        relief
                            .cost_ordinal
                            .map_or(Json::Null, |ordinal| n(u64::from(ordinal))),
                    ),
                    ("quantity_unit", n(u64::from(relief.quantity.unit))),
                    ("quantity", s(relief.quantity.mantissa.to_string())),
                    ("cost_unit", n(u64::from(relief.cost.unit))),
                    ("cost", s(relief.cost.mantissa.to_string())),
                    ("recorded_at", n(relief.recorded_at)),
                    ("live", Json::Bool(relief.live)),
                ],
            ));
        }
    }
    checks
}

pub(super) fn aging_checks(report: &crate::report::VerifiedAging) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "aging_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "age_basis",
                s("civil days since effective date; no contractual due date inferred"),
            ),
            (
                "selection",
                s("effective cutoff before settlement and reversal netting"),
            ),
            (
                "amount_basis",
                s("native units; separate debit and credit totals"),
            ),
            (
                "producer_authorization",
                s("not judged; saved capability bytes grant no current authority"),
            ),
        ],
    )];
    for (index, band) in report.bands.iter().enumerate() {
        checks.push(Check::pass(
            "aging_band",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("lower_inclusive", n(band.lower_inclusive)),
                (
                    "upper_inclusive",
                    band.upper_inclusive.map_or(Json::Null, n),
                ),
            ],
        ));
    }
    for aged in &report.items {
        let item = &aged.item;
        checks.push(Check::pass(
            "aging_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("open", s(item.open.to_string())),
                ("age_days", n(aged.age_days)),
                ("bucket", n(aged.bucket as u64)),
                ("applications", n(item.applications.len() as u64)),
            ],
        ));
        for application in &item.applications {
            checks.push(Check::pass(
                "aging_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    for cell in &report.cells {
        checks.push(Check::pass(
            "aging_cell",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", cell.account))),
                ("unit", n(u64::from(cell.unit_id))),
                ("bucket", n(cell.bucket as u64)),
                ("debits", s(cell.amounts.debits.to_string())),
                ("credits", s(cell.amounts.credits.to_string())),
                ("item_count", n(cell.amounts.item_count)),
            ],
        ));
    }
    for total in &report.totals {
        checks.push(Check::pass(
            "aging_total",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", total.account))),
                ("unit", n(u64::from(total.unit_id))),
                ("debits", s(total.amounts.debits.to_string())),
                ("credits", s(total.amounts.credits.to_string())),
                ("item_count", n(total.amounts.item_count)),
            ],
        ));
    }
    checks
}

pub(super) fn due_date_aging_checks(report: &crate::report::VerifiedDueDateAging) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "due_date_aging_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "age_basis",
                s("civil days past journaled contractual due dates"),
            ),
            (
                "settlement_order",
                s("earliest contractual installment first"),
            ),
            (
                "missing_terms",
                s("explicitly unscheduled; no inferred maturity"),
            ),
            (
                "economic_truth",
                s("not judged; the journal authenticates the recorded terms"),
            ),
        ],
    )];
    for (index, band) in report.bands.iter().enumerate() {
        checks.push(Check::pass(
            "due_date_aging_band",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("lower_inclusive", n(band.lower_inclusive)),
                (
                    "upper_inclusive",
                    band.upper_inclusive.map_or(Json::Null, n),
                ),
            ],
        ));
    }
    for row in &report.items {
        let item = &row.item;
        checks.push(Check::pass(
            "due_date_aging_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("item_open", s(item.open.to_string())),
                ("due_date", day(Some(row.due_date))),
                ("open", s(row.open.to_string())),
                ("days_past_due", n(row.days_past_due)),
                ("bucket", n(row.bucket as u64)),
            ],
        ));
    }
    for row in &report.unscheduled {
        let item = &row.item;
        let (reason, reason_code) = match row.reason {
            crate::report::VerifiedUnscheduled::NoTerms => ("no_terms", Json::Null),
            crate::report::VerifiedUnscheduled::MissingMaturity => ("missing_maturity", Json::Null),
            crate::report::VerifiedUnscheduled::Disputed { reason_code } => {
                ("disputed", n(u64::from(reason_code)))
            }
        };
        checks.push(Check::pass(
            "due_date_aging_unscheduled",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("open", s(item.open.to_string())),
                ("reason", s(reason)),
                ("reason_code", reason_code),
            ],
        ));
    }
    // A scheduled item may contribute several installments; emit its history
    // once, identified by the immutable original entry/ordinal.
    let mut shown = std::collections::BTreeSet::new();
    for item in report
        .items
        .iter()
        .map(|row| &row.item)
        .chain(report.unscheduled.iter().map(|row| &row.item))
    {
        if !shown.insert((item.entry, item.ordinal)) {
            continue;
        }
        for application in &item.applications {
            checks.push(Check::pass(
                "due_date_aging_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    for cell in &report.cells {
        checks.push(Check::pass(
            "due_date_aging_cell",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", cell.account))),
                ("unit", n(u64::from(cell.unit_id))),
                ("bucket", n(cell.bucket as u64)),
                ("debits", s(cell.amounts.debits.to_string())),
                ("credits", s(cell.amounts.credits.to_string())),
                ("item_count", n(cell.amounts.item_count)),
            ],
        ));
    }
    for (name, totals) in [
        ("due_date_aging_total", &report.totals),
        (
            "due_date_aging_unscheduled_total",
            &report.unscheduled_totals,
        ),
    ] {
        for total in totals {
            checks.push(Check::pass(
                name,
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", total.account))),
                    ("unit", n(u64::from(total.unit_id))),
                    ("debits", s(total.amounts.debits.to_string())),
                    ("credits", s(total.amounts.credits.to_string())),
                    ("item_count", n(total.amounts.item_count)),
                ],
            ));
        }
    }
    checks
}
