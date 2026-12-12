//! Account, summary trial balance, and balance explanation verification checks.

use super::*;

pub(super) fn account_check(
    name: &'static str,
    account: &crate::report::VerifiedReportAccount,
) -> Check {
    let policy = match account.unit_policy {
        crate::report::OpenItemUnitPolicy::Single(unit) => format!("single:{unit}"),
        crate::report::OpenItemUnitPolicy::AnyCurrency => "any_currency".into(),
        crate::report::OpenItemUnitPolicy::AnyUnit => "any_unit".into(),
    };
    Check::pass(
        name,
        "recomputation",
        vec![
            ("account", s(format!("{:032x}", account.account))),
            ("code", s(&account.code)),
            ("name", s(&account.name)),
            ("account_type", n(u64::from(account.account_type))),
            (
                "normal_balance",
                s(if account.normal_balance == 0 {
                    "debit"
                } else {
                    "credit"
                }),
            ),
            ("is_leaf", Json::Bool(account.is_leaf)),
            ("unit_policy", s(policy)),
            (
                "limit_lower",
                account
                    .limit
                    .as_ref()
                    .and_then(|limit| limit.lower)
                    .map_or(Json::Null, |value| s(value.to_string())),
            ),
            (
                "limit_upper",
                account
                    .limit
                    .as_ref()
                    .and_then(|limit| limit.upper)
                    .map_or(Json::Null, |value| s(value.to_string())),
            ),
            (
                "limit_scope",
                account.limit.as_ref().map_or(Json::Null, |limit| {
                    s(if limit.period_scoped {
                        "period"
                    } else {
                        "lifetime"
                    })
                }),
            ),
            ("created_at", n(account.created_at)),
        ],
    )
}

pub(super) fn summary_checks(report: &crate::report::VerifiedSummaryTrialBalance) -> Vec<Check> {
    let (selection, roots) = match &report.scope {
        crate::report::SummaryScope::AllRoots => ("all_roots", Json::Null),
        crate::report::SummaryScope::Selected(roots) => (
            "selected_roots",
            Json::List(roots.iter().map(|id| s(format!("{id:032x}"))).collect()),
        ),
    };
    let mut checks = vec![Check::pass(
        "summary_coverage",
        "recomputation",
        vec![
            ("selection", s(selection)),
            ("selected_roots", roots),
            ("complete", Json::Bool(report.is_complete())),
            ("group_count", n(report.groups.len() as u64)),
            (
                "uncovered_leaf_count",
                n(report.uncovered_leaves.len() as u64),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("source_scope", s("complete native trial balance")),
            (
                "coverage",
                s("all historical posting leaves, including zero activity"),
            ),
        ],
    )];
    for group in &report.groups {
        let mut check = account_check("summary_group", &group.account);
        check.detail.extend([
            ("leaf_count", n(group.leaves.len() as u64)),
            ("row_count", n(group.rows.len() as u64)),
        ]);
        checks.push(check);
        for leaf in &group.leaves {
            let mut check = account_check("summary_leaf", leaf);
            check
                .detail
                .push(("root", s(format!("{:032x}", group.account.account))));
            checks.push(check);
        }
        for row in &group.rows {
            checks.push(Check::pass(
                "summary_row",
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", row.account))),
                    ("code", s(&row.code)),
                    ("unit", n(u64::from(row.unit))),
                    ("debits", s(row.debits.to_string())),
                    ("credits", s(row.credits.to_string())),
                    ("debits_pending", s(row.debits_pending.to_string())),
                    ("credits_pending", s(row.credits_pending.to_string())),
                ],
            ));
        }
    }
    for leaf in &report.uncovered_leaves {
        checks.push(account_check("summary_uncovered_leaf", leaf));
    }
    for (&unit, &(debits, credits)) in &report.unit_totals {
        let (debits_pending, credits_pending) = report.pending_unit_totals[&unit];
        checks.push(Check::pass(
            "summary_unit_total",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit))),
                ("debits", s(debits.to_string())),
                ("credits", s(credits.to_string())),
                ("debits_pending", s(debits_pending.to_string())),
                ("credits_pending", s(credits_pending.to_string())),
                ("selection", s("selected monetary source rows only")),
            ],
        ));
    }
    checks
}

pub(super) fn explanation_checks(report: &crate::report::VerifiedBalanceExplanation) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "balance_explanation",
            "authenticated_parameters",
            vec![
                ("account", s(format!("{:032x}", report.account))),
                ("period", s(&report.period)),
                ("known_at", n(report.known_at)),
                ("unit_universe_source", s("authenticated-registry")),
                ("reason_code_source", s("authenticated-registry")),
                ("history", s("complete recorded-time cell history")),
                (
                    "evidence_heads",
                    s("committed citations; document authenticity not judged"),
                ),
            ],
        ),
        account_check("balance_explanation_account", &report.account_row),
        Check::pass(
            "balance_explanation_fold",
            "recomputation",
            vec![
                ("scope", s("whole selected period")),
                ("fold_digest", h(&report.fold_digest)),
                ("watermark", report.watermark.map_or(Json::Null, n)),
                (
                    "last_changed_at",
                    report.last_changed_at().map_or(Json::Null, n),
                ),
                ("posted_cells", n(report.cells.len() as u64)),
                ("pending_cells", n(report.pending.len() as u64)),
            ],
        ),
    ];
    for (column, cells) in [("posted", &report.cells), ("pending", &report.pending)] {
        for cell in cells {
            checks.push(Check::pass(
                "balance_explanation_cell",
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", cell.account))),
                    ("period", s(&cell.period)),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("column", s(column)),
                    ("debits", s(cell.debits.to_string())),
                    ("credits", s(cell.credits.to_string())),
                    ("entry_count", n(cell.entry_count)),
                ],
            ));
        }
    }
    for c in &report.contributions {
        checks.push(Check::pass(
            "balance_contribution",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", c.entry))),
                ("entry_digest", h(&c.entry_digest)),
                ("class", n(u64::from(c.class))),
                ("effective_date", day(Some(c.effective_date))),
                ("recorded_at", n(c.recorded_at)),
                ("visible_at", n(c.visible_at)),
                ("ordinal", n(u64::from(c.ordinal))),
                ("side", s(if c.debit { "debit" } else { "credit" })),
                ("unit", n(u64::from(c.unit_id))),
                ("mantissa", s(c.mantissa.to_string())),
                ("column", s(c.column.name())),
                ("released_at", c.released_at.map_or(Json::Null, n)),
                (
                    "resolves",
                    c.resolves.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                ),
            ],
        ));
        for lineage in &c.supersedes {
            let reason = &report.supersession_reasons[&lineage.reason_code];
            checks.push(Check::pass(
                "balance_contribution_supersession",
                "authenticated_journal",
                vec![
                    ("entry", s(format!("{:032x}", c.entry))),
                    ("ordinal", n(u64::from(c.ordinal))),
                    ("target", s(format!("{:032x}", lineage.target))),
                    ("target_digest", h(&lineage.entry_digest)),
                    ("kind", n(u64::from(lineage.kind))),
                    ("reason_code", n(u64::from(lineage.reason_code))),
                    ("reason_name", s(&reason.name)),
                    ("reason_meaning", s(&reason.meaning)),
                ],
            ));
        }
        for evidence in &c.evidence {
            checks.push(Check::pass(
                "balance_contribution_evidence",
                "authenticated_journal",
                vec![
                    ("entry", s(format!("{:032x}", c.entry))),
                    ("ordinal", n(u64::from(c.ordinal))),
                    ("document_oid", h(&evidence.document_oid)),
                    ("doc_commit", h(&evidence.doc_commit)),
                    ("role", n(u64::from(evidence.role))),
                ],
            ));
        }
    }
    for change in &report.history {
        checks.push(Check::pass(
            "balance_history",
            "recomputation",
            vec![
                ("recorded_at", n(change.recorded_at)),
                ("unit", n(u64::from(change.unit_id))),
                ("debits", s(change.debits.to_string())),
                ("credits", s(change.credits.to_string())),
                ("debits_pending", s(change.debits_pending.to_string())),
                ("credits_pending", s(change.credits_pending.to_string())),
            ],
        ));
    }
    checks
}
