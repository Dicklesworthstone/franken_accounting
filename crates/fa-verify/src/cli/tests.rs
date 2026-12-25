use super::bundle_ads::ads_checks;
use super::statement_checks::cash_basis;
use super::*;

#[test]
fn custom_statement_checks_separate_journal_binding_from_human_admission_and_rounding() {
    use crate::report::{
        PresentedStatementLine, VerifiedCustomActivation, VerifiedCustomStatement,
        VerifiedPresentedStatement, VerifiedStatement,
    };
    let mut custom = VerifiedCustomStatement {
        activation: VerifiedCustomActivation {
            activation: 19,
            activated_at: 11,
            effective_from: 0,
            chart_digest: [4; 32],
            approval_refs: vec![(21, [5; 32]), (22, [5; 32])],
            approval_admission_verified: false,
            definition_birth_verified: false,
        },
        statement: VerifiedStatement {
            definition_name: "company-income".into(),
            definition_version: 2,
            definition_digest: [3; 32],
            kind: "IncomeStatement",
            units: vec![7],
            columns: vec![],
            lines: vec![],
            mappings: vec![],
        },
        functional_unit: Some(7),
        presented: Some(VerifiedPresentedStatement {
            rounding_law: 3,
            scale_reduction_digits: 2,
            divisor: 100,
            lines: vec![PresentedStatementLine {
                code: "rounding.total".into(),
                label: "Presentation rounding".into(),
                unit: 7,
                exact_amounts: vec![0],
                presented_amounts: vec![-1],
                rounding_errors: vec![-100],
                is_residual_line: true,
            }],
        }),
        book_parameters_source: Some(
            "certificate-bound-report-parameters; genesis-registration-not-proved",
        ),
    };
    let checks = custom_statement_checks(&custom);
    let rendered = report("report", true, &checks);
    assert_eq!(rendered.exit, EXIT_VERIFIED);
    for expected in [
        "custom_statement_recomputation",
        "\"approval_references\":2",
        "\"approval_admission_verified\":false",
        "\"definition_birth_verified\":false",
        "\"approval_row_birth\":\"not_judged\"",
        "\"human_profiles\":\"not_judged\"",
        "\"separation_of_duties\":\"not_judged\"",
        "\"security_policy_admission\":\"not_judged\"",
        "\"genesis_registration\":\"not_judged\"",
        "\"external_rate_truth\":\"not_judged\"",
        "\"base_unit\":7",
        "\"valuation_basis\":\"retained-base-amounts\"",
        "\"rounding_law\":3",
        "\"divisor\":\"100\"",
        "\"exact_amounts\":[\"0\"]",
        "\"presented_amounts\":[\"-1\"]",
        "\"rounding_errors\":[\"-100\"]",
        "\"is_residual_line\":true",
    ] {
        assert!(
            rendered.stdout.contains(expected),
            "{expected}: {}",
            rendered.stdout
        );
    }
    assert!(checks.iter().all(|check| check.scope == "recomputation"));
    custom.functional_unit = None;
    custom.book_parameters_source = None;
    custom.presented = None;
    let native = custom_statement_checks(&custom);
    assert_eq!(native.len(), 1);
    assert_eq!(native[0].name, "custom_statement_recomputation");
}

#[test]
fn functional_statement_trace_discloses_every_frontier_and_retained_rate_premises() {
    use crate::report::{
        StatementDiffValuation, VerifiedStatement, VerifiedStatementDiff,
        VerifiedStatementPublication, VerifiedStatementTrace,
    };
    let statement = VerifiedStatement {
        definition_name: "income-statement".into(),
        definition_version: 1,
        definition_digest: [4; 32],
        kind: "IncomeStatement",
        units: vec![7],
        columns: vec![],
        lines: vec![],
        mappings: vec![],
    };
    let mut trace = VerifiedStatementTrace {
        summary: VerifiedStatementDiff {
            custom: None,
            valuation: StatementDiffValuation::Functional {
                base_unit: 7,
                book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
            },
            before_known_at: 11,
            after_known_at: 12,
            before_digest: [5; 32],
            after_digest: [6; 32],
            before: statement.clone(),
            after: statement,
            lines: vec![],
            mapping_changes: vec![],
        },
        publications: vec![VerifiedStatementPublication {
            recorded_at: 12,
            before_source_digest: [7; 32],
            after_source_digest: [8; 32],
            entries: vec![],
            changes: vec![],
            mapping_changes: vec![],
        }],
    };
    let checks = statement_trace_checks(&trace, "authenticated-registry");
    let basis = checks
        .iter()
        .find(|check| check.name == "functional_statement_trace_basis")
        .expect("a functional trace must disclose its historical valuation basis");
    let mut json = String::new();
    basis.json().write(&mut json);
    for expected in [
        "\"base_unit\":7",
        "\"valuation_basis\":\"retained-base-amounts\"",
        "exact Rate subset at every consecutive source frontier",
        "authenticated import history at or before first use",
        "\"genesis_registration\":\"not_judged\"",
        "\"registry_activation\":\"not_judged\"",
        "\"external_rate_truth\":\"not_judged\"",
        "\"case_admission\":\"not_judged\"",
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    let publication = checks
        .iter()
        .find(|check| check.name == "statement_trace_publication")
        .expect("a zero-effect publication must still be displayed");
    let mut json = String::new();
    publication.json().write(&mut json);
    assert!(json.contains("\"recorded_at\":12"), "{json}");
    assert!(json.contains("\"unchanged\":true"), "{json}");
    trace.summary.valuation = StatementDiffValuation::Native;
    assert!(
        statement_trace_checks(&trace, "authenticated-registry")
            .iter()
            .all(|check| check.name != "functional_statement_trace_basis")
    );
}

#[test]
fn functional_statement_diff_renders_arithmetic_scope_without_case_or_rate_truth_claims() {
    use crate::report::{StatementDiffValuation, VerifiedStatement, VerifiedStatementDiff};
    let statement = VerifiedStatement {
        definition_name: "income-statement".into(),
        definition_version: 1,
        definition_digest: [4; 32],
        kind: "IncomeStatement",
        units: vec![7],
        columns: vec![],
        lines: vec![],
        mappings: vec![],
    };
    let mut comparison = VerifiedStatementDiff {
        custom: None,
        valuation: StatementDiffValuation::Functional {
            base_unit: 7,
            book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
        },
        before_known_at: 11,
        after_known_at: 19,
        before_digest: [5; 32],
        after_digest: [6; 32],
        before: statement.clone(),
        after: statement,
        lines: vec![],
        mapping_changes: vec![],
    };
    let checks = statement_diff_checks(&comparison, "authenticated-registry");
    let basis = checks
        .iter()
        .find(|check| check.name == "functional_statement_diff_basis")
        .expect("functional comparisons must disclose their valuation premises");
    assert_eq!(basis.scope, "recomputation");
    assert!(matches!(basis.verdict, Verdict::Pass));
    let mut json = String::new();
    basis.json().write(&mut json);
    for expected in [
        "\"base_unit\":7",
        "\"valuation_basis\":\"retained-base-amounts\"",
        "\"historical_rate_closure\":\"exact Rate documents referenced by authenticated entries at each original frontier\"",
        "\"rate_visibility\":\"original signed ImportReceipt history through first use at each frontier\"",
        "\"book_parameters_source\":\"certificate-bound-report-parameters; genesis-registration-not-proved\"",
        "\"genesis_registration\":\"not_judged\"",
        "\"registry_activation\":\"not_judged\"",
        "\"external_rate_truth\":\"not_judged\"",
        "\"case_admission\":\"not_judged\"",
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    comparison.valuation = StatementDiffValuation::Native;
    assert!(
        statement_diff_checks(&comparison, "authenticated-registry")
            .iter()
            .all(|check| check.name != "functional_statement_diff_basis")
    );
    assert_eq!(statement_diff_mode(&comparison), "statement_diff");
    comparison.custom = Some(crate::report::VerifiedCustomStatementComparison {
        activation: crate::report::VerifiedCustomActivation {
            activation: 91,
            activated_at: 5,
            effective_from: 0,
            chart_digest: [8; 32],
            approval_refs: vec![(7, [9; 32]), (8, [10; 32])],
            approval_admission_verified: false,
            definition_birth_verified: false,
        },
        before_presented: Some(crate::report::VerifiedPresentedStatement {
            rounding_law: 1,
            scale_reduction_digits: 1,
            divisor: 10,
            lines: vec![],
        }),
        after_presented: Some(crate::report::VerifiedPresentedStatement {
            rounding_law: 1,
            scale_reduction_digits: 1,
            divisor: 10,
            lines: vec![],
        }),
    });
    assert_eq!(statement_diff_mode(&comparison), "custom_statement_diff");
    let checks = statement_diff_checks(&comparison, "authenticated-registry");
    let mut json = String::new();
    for check in &checks {
        check.json().write(&mut json);
    }
    for expected in [
        "\"approval_admission_verified\":false",
        "\"definition_birth_verified\":false",
        "\"deltas\":\"exact unrounded statement amounts\"",
        "\"source_presentations\":\"independently recomputed at both original frontiers\"",
        "\"side\":\"before\"",
        "\"side\":\"after\"",
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    assert_eq!(
        checks
            .iter()
            .filter(|check| check.name == "custom_statement_presentation")
            .count(),
        2,
    );
    comparison.valuation = StatementDiffValuation::Functional {
        base_unit: 7,
        book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
    };
    assert_eq!(
        statement_diff_mode(&comparison),
        "functional_custom_statement_diff"
    );
    let mut trace = crate::report::VerifiedStatementTrace {
        summary: comparison,
        publications: Vec::new(),
    };
    assert_eq!(
        statement_trace_mode(&trace),
        "functional_custom_statement_trace"
    );
    let mut json = String::new();
    for check in statement_trace_checks(&trace, "authenticated-registry") {
        check.json().write(&mut json);
    }
    for expected in [
        "custom_statement_trace_basis",
        "same original definition, activation, periods, comparatives and presentation at every frontier",
        "independently recomputed at every consecutive source frontier",
        "exact unrounded statement amounts",
        "exact Rate subset at every consecutive source frontier",
        "\"human_activation_admission\":\"not_judged\"",
        "\"approval_admission_verified\":false",
    ] {
        assert!(json.contains(expected), "{expected}: {json}");
    }
    trace.summary.valuation = StatementDiffValuation::Native;
    assert_eq!(statement_trace_mode(&trace), "custom_statement_trace");
}

#[test]
fn reconciliation_renders_discrepancies_as_verified_data_with_exact_amounts() {
    use crate::report::*;
    let report = VerifiedAgingReconciliation {
        book_id: [3; 16],
        known_at: 9,
        effective_through: 40,
        account: VerifiedReportAccount {
            account: 9,
            code: "ar".into(),
            name: "Receivable".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: OpenItemUnitPolicy::AnyCurrency,
            limit: None,
            created_at: 2,
        },
        aging: VerifiedAging {
            book_id: [3; 16],
            known_at: 9,
            effective_through: 40,
            account_filter: Some(9),
            source_certificate_digest: [4; 32],
            bands: vec![],
            items: vec![],
            cells: vec![],
            totals: vec![],
        },
        control_rows: vec![],
        rows: vec![VerifiedAgingReconciliationRow {
            unit_id: 7,
            posted_debits: i128::MAX,
            posted_credits: 0,
            pending_debits: 27,
            pending_credits: 0,
            open_debits: 10,
            open_credits: 0,
            open_item_count: 1,
            posted_net: i128::MAX,
            open_net: 10,
            difference: i128::MAX - 10,
        }],
        aging_certificate_digest: [5; 32],
        control_certificate_digest: [6; 32],
    };
    let checks = reconciliation_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "aging_reconciliation",
            "aging_reconciliation_account",
            "aging_reconciliation_row",
        ]
    );
    assert!(
        checks
            .iter()
            .all(|check| matches!(check.verdict, Verdict::Pass))
    );
    let mut json = String::new();
    for check in checks {
        check.json().write(&mut json);
    }
    for expected in [
        format!("\"posted_debits\":\"{}\"", i128::MAX),
        format!("\"difference\":\"{}\"", i128::MAX - 10),
        "\"pending_debits\":\"27\"".into(),
        "\"reconciled\":false".into(),
        "\"unit\":7".into(),
        format!("\"aging_certificate_digest\":\"{}\"", "05".repeat(32)),
        format!("\"control_certificate_digest\":\"{}\"", "06".repeat(32)),
        "\"external_subledger\":\"not judged\"".into(),
    ] {
        assert!(json.contains(&expected), "{expected}: {json}");
    }
}

#[test]
fn balance_explanation_renders_exact_history_and_authenticated_provenance() {
    use crate::report::{
        ExplanationCell, ExplanationCellChange, ExplanationColumn, ExplanationContribution,
        ExplanationEvidence, ExplanationReason, ExplanationSupersession, OpenItemUnitPolicy,
        VerifiedBalanceExplanation, VerifiedReportAccount,
    };
    let report = VerifiedBalanceExplanation {
        account: 9,
        account_row: VerifiedReportAccount {
            account: 9,
            code: "cash".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: OpenItemUnitPolicy::Single(1),
            limit: None,
            created_at: 2,
        },
        period: "P1".into(),
        known_at: 9,
        fold_digest: [3; 32],
        watermark: Some(9),
        cells: vec![ExplanationCell {
            account: 9,
            unit_id: 1,
            period: "P1".into(),
            debits: 0,
            credits: i128::MAX,
            entry_count: 1,
        }],
        pending: vec![],
        contributions: vec![ExplanationContribution {
            entry: 2,
            entry_digest: [4; 32],
            class: 4,
            effective_date: 10,
            recorded_at: 9,
            visible_at: 9,
            ordinal: 0,
            debit: false,
            unit_id: 1,
            mantissa: i128::MAX,
            column: ExplanationColumn::Posted,
            released_at: None,
            resolves: None,
            supersedes: vec![ExplanationSupersession {
                target: 1,
                entry_digest: [5; 32],
                kind: 1,
                reason_code: 1,
            }],
            evidence: vec![ExplanationEvidence {
                document_oid: [7; 32],
                doc_commit: [8; 32],
                role: 2,
            }],
        }],
        history: vec![ExplanationCellChange {
            recorded_at: 9,
            unit_id: 1,
            debits: 0,
            credits: i128::MAX,
            debits_pending: 0,
            credits_pending: 0,
        }],
        supersession_reasons: std::collections::BTreeMap::from([(
            1,
            ExplanationReason {
                code: 1,
                name: "Historical name".into(),
                meaning: "Historical reason meaning".into(),
            },
        )]),
    };
    let checks = explanation_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "balance_explanation",
            "balance_explanation_account",
            "balance_explanation_fold",
            "balance_explanation_cell",
            "balance_contribution",
            "balance_contribution_supersession",
            "balance_contribution_evidence",
            "balance_history",
        ]
    );
    let mut json = String::new();
    for check in checks {
        Json::Obj(check.detail).write(&mut json);
    }
    for expected in [
        format!("\"mantissa\":\"{}\"", i128::MAX),
        format!("\"credits\":\"{}\"", i128::MAX),
        "\"reason_code\":1".into(),
        "\"reason_name\":\"Historical name\"".into(),
        "\"reason_meaning\":\"Historical reason meaning\"".into(),
        "\"entry_count\":1".into(),
        "\"scope\":\"whole selected period\"".into(),
        format!("\"document_oid\":\"{}\"", "07".repeat(32)),
        format!("\"doc_commit\":\"{}\"", "08".repeat(32)),
        "\"evidence_heads\":\"committed citations; document authenticity not judged\"".into(),
    ] {
        assert!(json.contains(&expected), "{expected}: {json}");
    }
}

#[test]
fn roll_forward_renders_exact_signed_rows_and_complete_classified_citations() {
    use crate::report::*;
    let bucket = RollForwardBucket {
        class: 4,
        reason_code: "supersession:1,2".into(),
        rule_digest: Some([7; 32]),
    };
    let report = VerifiedRollForward {
        book_id: [3; 16],
        known_at: 9,
        label: "Lead schedule".into(),
        effective_from: 10,
        effective_through: 40,
        source_certificate_digest: [4; 32],
        accounts: vec![RollForwardAccount {
            id: 1,
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            is_leaf: true,
        }],
        units: vec![0],
        buckets: vec![bucket.clone()],
        rows: vec![RollForwardRow {
            account_id: 1,
            unit_id: 0,
            opening: i128::MAX,
            activity: vec![-i128::MAX],
            net_change: -i128::MAX,
            closing: 0,
        }],
        movements: vec![RollForwardMovement {
            entry_digest: [5; 32],
            leg_index: 2,
            recorded_seq: 8,
            effective_day: 30,
            account_id: 1,
            unit_id: 0,
            bucket,
            debits: 0,
            credits: i128::MAX,
        }],
    };
    let checks = roll_forward_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "roll_forward_parameters",
            "roll_forward_account",
            "roll_forward_bucket",
            "roll_forward_row",
            "roll_forward_movement",
        ]
    );
    let render = |index: usize| {
        let mut value = String::new();
        Json::Obj(checks[index].detail.clone()).write(&mut value);
        value
    };
    assert!(render(0).contains("rule execution not judged"));
    assert!(render(2).contains("\"reason_code\":\"supersession:1,2\""));
    assert!(render(2).contains(&format!("\"rule_digest\":\"{}\"", "07".repeat(32))));
    assert!(render(3).contains(&format!("\"activity\":[\"{}\"]", -i128::MAX)));
    assert!(render(3).contains(&format!("\"opening\":\"{}\"", i128::MAX)));
    assert!(render(4).contains("\"recorded_seq\":8"));
    assert!(render(4).contains("\"leg_index\":2"));
    assert!(render(4).contains(&format!("\"entry_digest\":\"{}\"", "05".repeat(32))));
    assert!(render(4).contains(&format!("\"credits\":\"{}\"", i128::MAX)));
}

#[test]
fn general_ledger_detail_renders_exact_amounts_and_separate_source_trust_scope() {
    use crate::report::*;
    let detail = VerifiedGeneralLedgerDetail {
        source_certificate_digest: [4; 32],
        source_output_digest: [5; 32],
        output_digest: [6; 32],
        output: Vec::new(),
        ledger: VerifiedGeneralLedger {
            book_id: [3; 16],
            known_at: 9,
            label: "Selected ledger".into(),
            effective_from: 10,
            effective_through: 40,
            accounts: vec![RollForwardAccount {
                id: 1,
                code: "3000".into(),
                name: "Equity".into(),
                account_type: 3,
                is_leaf: true,
            }],
            units: vec![0],
            buckets: vec![RollForwardBucket {
                class: 4,
                reason_code: "supersession:1".into(),
                rule_digest: Some([7; 32]),
            }],
            cells: vec![GeneralLedgerCell {
                account_id: 1,
                unit_id: 0,
                opening: -i128::MAX,
                debits: i128::MAX,
                credits: 0,
                net_change: i128::MAX,
                closing: 0,
                line_start: 0,
                line_end: 1,
            }],
            lines: vec![GeneralLedgerLine {
                cell_index: 0,
                entry_digest: [8; 32],
                leg_index: 2,
                recorded_seq: 8,
                effective_day: 20,
                bucket_index: 0,
                debits: i128::MAX,
                credits: 0,
                running_balance: 0,
            }],
        },
    };
    let checks = general_ledger_checks(&detail);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "general_ledger_detail",
            "general_ledger_cell",
            "general_ledger_line"
        ]
    );
    assert!(checks.iter().all(|check| check.scope == "recomputation"));
    let output = report("report", true, &checks);
    assert_eq!(output.exit, EXIT_VERIFIED);
    for expected in [
        format!("\"source_certificate_digest\":\"{}\"", "04".repeat(32)),
        format!("\"source_output_digest\":\"{}\"", "05".repeat(32)),
        format!("\"detail_output_digest\":\"{}\"", "06".repeat(32)),
        "\"output_binding\":\"deterministic_projection_of_verified_roll_forward\"".into(),
        "\"balance_basis\":\"selected_prefix_effective_order\"".into(),
        "\"sign_convention\":\"debit_minus_credit\"".into(),
        "\"economic_truth\":\"not_judged\"".into(),
        "\"source_document_authenticity\":\"not_judged\"".into(),
        "\"code\":\"3000\"".into(),
        format!("\"opening\":\"{}\"", -i128::MAX),
        format!("\"debits\":\"{}\"", i128::MAX),
        "\"running_balance\":\"0\"".into(),
        "\"recorded_seq\":8".into(),
        "\"leg_index\":2".into(),
        "\"reason_code\":\"supersession:1\"".into(),
        format!("\"rule_digest\":\"{}\"", "07".repeat(32)),
    ] {
        assert!(
            output.stdout.contains(&expected),
            "{expected}: {}",
            output.stdout
        );
    }
    assert_eq!(
        output,
        report("report", true, &general_ledger_checks(&detail))
    );
    let human = report("report", false, &checks);
    assert_eq!(human.exit, EXIT_VERIFIED);
    assert!(human.stdout.contains("general_ledger_line"));
    assert!(human.stdout.contains("source_certificate_digest"));
}

#[test]
fn cash_flow_renders_exact_gross_sections_gl_and_policy_derivation() {
    use crate::report::*;
    let assignment = CashFlowAssignment {
        entry_digest: [5; 32],
        leg_index: 2,
        activity: CashFlowActivity::Operating,
    };
    let mut report = VerifiedCashFlow {
        source_certificate_digest: [4; 32],
        ledger: VerifiedGeneralLedger {
            book_id: [3; 16],
            known_at: 9,
            label: "Cash source".into(),
            effective_from: 10,
            effective_through: 40,
            accounts: vec![RollForwardAccount {
                id: 1,
                code: "1000".into(),
                name: "Cash".into(),
                account_type: 1,
                is_leaf: true,
            }],
            units: vec![0, 7],
            buckets: vec![RollForwardBucket {
                class: 4,
                reason_code: "supersession:1".into(),
                rule_digest: Some([7; 32]),
            }],
            cells: vec![
                GeneralLedgerCell {
                    account_id: 1,
                    unit_id: 0,
                    opening: i128::MAX,
                    debits: 0,
                    credits: i128::MAX,
                    net_change: -i128::MAX,
                    closing: 0,
                    line_start: 0,
                    line_end: 1,
                },
                GeneralLedgerCell {
                    account_id: 1,
                    unit_id: 7,
                    opening: 0,
                    debits: 0,
                    credits: 0,
                    net_change: 0,
                    closing: 0,
                    line_start: 1,
                    line_end: 1,
                },
            ],
            lines: vec![GeneralLedgerLine {
                cell_index: 0,
                entry_digest: [5; 32],
                leg_index: 2,
                recorded_seq: 8,
                effective_day: 30,
                bucket_index: 0,
                debits: 0,
                credits: i128::MAX,
                running_balance: 0,
            }],
        },
        definition: CashFlowDefinition {
            name: "Cash policy €".into(),
            cash_accounts: vec![1],
            assignments: vec![assignment.clone()],
        },
        units: vec![
            CashFlowUnit {
                unit_id: 0,
                opening: i128::MAX,
                operating: CashFlowSection {
                    inflows: 0,
                    outflows: i128::MAX,
                    net: -i128::MAX,
                },
                investing: CashFlowSection::default(),
                financing: CashFlowSection::default(),
                exchange_effects: CashFlowSection::default(),
                net_change: -i128::MAX,
                closing: 0,
            },
            CashFlowUnit {
                unit_id: 7,
                opening: 0,
                operating: CashFlowSection::default(),
                investing: CashFlowSection::default(),
                financing: CashFlowSection::default(),
                exchange_effects: CashFlowSection::default(),
                net_change: 0,
                closing: 0,
            },
        ],
        policy: Some(VerifiedCashFlowPolicy {
            source_certificate_digest: [6; 32],
            policy: CashFlowPolicy {
                name: "Cash policy €".into(),
                cash_accounts: vec![1],
                account_rules: vec![CashFlowAccountRule {
                    account_id: 9,
                    activity: CashFlowActivity::Investing,
                }],
                overrides: vec![assignment],
            },
            decisions: vec![CashFlowPolicyDecision {
                entry_digest: [5; 32],
                leg_index: 2,
                activity: CashFlowActivity::Operating,
                basis: CashFlowDecisionBasis::ExplicitOverride,
            }],
        }),
    };
    let checks = cash_flow_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "cash_flow_parameters",
            "cash_flow_account",
            "cash_flow_bucket",
            "cash_flow_cell",
            "cash_flow_cell",
            "cash_flow_movement",
            "cash_flow_unit",
            "cash_flow_unit",
            "cash_flow_policy",
            "cash_flow_rule",
            "cash_flow_override",
            "cash_flow_decision",
        ]
    );
    let render = |index: usize| {
        let mut value = String::new();
        Json::Obj(checks[index].detail.clone()).write(&mut value);
        value
    };
    assert!(render(0).contains("\"economic_classification\":\"not_judged\""));
    assert!(render(0).contains("\"units\":[0,7]"));
    assert!(render(2).contains("\"reason_code\":\"supersession:1\""));
    assert!(render(3).contains(&format!("\"credits\":\"{}\"", i128::MAX)));
    assert!(render(4).contains("\"line_start\":1,\"line_end\":1"));
    assert!(render(5).contains(&format!("\"entry_digest\":\"{}\"", "05".repeat(32))));
    assert!(render(5).contains("\"recorded_seq\":8"));
    assert!(render(5).contains("\"leg_index\":2"));
    assert!(render(5).contains("\"running_balance\":\"0\""));
    assert!(render(6).contains(&format!(
        "\"operating\":{{\"inflows\":\"0\",\"outflows\":\"{}\",\"net\":\"{}\"}}",
        i128::MAX,
        -i128::MAX
    )));
    assert!(render(7).contains("\"unit\":7,\"opening\":\"0\""));
    assert!(render(8).contains(&format!(
        "\"source_certificate_digest\":\"{}\"",
        "06".repeat(32)
    )));
    assert!(render(9).contains("\"activity\":\"investing\""));
    assert!(render(11).contains("\"basis\":\"explicit_override\""));
    let policy = report.policy.take();
    assert_eq!(cash_flow_checks(&report).len(), 8);
    assert_eq!(
        cash_basis(CashFlowDecisionBasis::AccountRules),
        "account_rules"
    );
    assert_eq!(
        cash_basis(CashFlowDecisionBasis::InternalTransfer),
        "internal_transfer"
    );
    assert_eq!(
        cash_basis(CashFlowDecisionBasis::CounterLegs),
        "counter_legs"
    );
    let mut split = VerifiedSplitCashFlow {
        source_certificate_digest: report.source_certificate_digest,
        ledger: report.ledger,
        definition: CashFlowSplitDefinition {
            name: "Original principal and interest".into(),
            cash_accounts: vec![1],
            splits: vec![CashFlowLegSplit {
                entry_digest: [5; 32],
                leg_index: 2,
                reason: "Documented principal and interest".into(),
                portions: vec![
                    CashFlowPortion {
                        activity: CashFlowActivity::Operating,
                        amount: 7,
                    },
                    CashFlowPortion {
                        activity: CashFlowActivity::Financing,
                        amount: i128::MAX - 7,
                    },
                ],
            }],
        },
        units: report.units,
        policy: None,
    };
    let checks = split_cash_flow_checks(&split);
    assert_eq!(checks.len(), 8);
    assert_eq!(checks[5].name, "split_cash_flow_movement");
    let mut movement = String::new();
    Json::Obj(checks[5].detail.clone()).write(&mut movement);
    assert!(movement.contains("Documented principal and interest"));
    assert!(movement.contains("\"activity\":\"operating\",\"amount\":\"7\""));
    assert!(movement.contains(&format!(
        "\"activity\":\"financing\",\"amount\":\"{}\"",
        i128::MAX - 7
    )));
    assert!(movement.contains("\"leg_index\":2"));
    split.policy = policy;
    assert_eq!(
        split_cash_flow_checks(&split)[8..]
            .iter()
            .map(|check| check.name)
            .collect::<Vec<_>>(),
        [
            "cash_flow_policy",
            "cash_flow_rule",
            "cash_flow_override",
            "cash_flow_decision",
        ],
        "a policy that divides legs prints its derivation as well"
    );
}

#[test]
fn aging_renders_effective_age_bands_exact_totals_and_undone_applications() {
    use crate::report::*;
    let amounts = VerifiedAgingAmounts {
        debits: i128::MAX,
        credits: 0,
        item_count: 1,
    };
    let report = VerifiedAging {
        book_id: [3; 16],
        known_at: 9,
        effective_through: 40,
        account_filter: Some(9),
        source_certificate_digest: [4; 32],
        bands: vec![VerifiedAgingBand {
            lower_inclusive: 0,
            upper_inclusive: None,
        }],
        items: vec![VerifiedAgedOpenItem {
            item: VerifiedOpenItem {
                entry: 1,
                ordinal: 0,
                account: 9,
                unit_id: 1,
                debit: true,
                effective_date: 10,
                recorded_at: 3,
                original: i128::MAX,
                applied: 0,
                applied_out: 0,
                open: i128::MAX,
                applications: vec![VerifiedApplication {
                    entry: 2,
                    ordinal: 1,
                    amount: 40,
                    recorded_at: 4,
                    live: false,
                }],
            },
            age_days: 30,
            bucket: 0,
        }],
        cells: vec![VerifiedAgingCell {
            account: 9,
            unit_id: 1,
            bucket: 0,
            amounts: amounts.clone(),
        }],
        totals: vec![VerifiedAgingTotal {
            account: 9,
            unit_id: 1,
            amounts,
        }],
    };
    let checks = aging_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "aging_parameters",
            "aging_band",
            "aging_item",
            "aging_application",
            "aging_cell",
            "aging_total",
        ]
    );
    let render = |index: usize| {
        let mut rendered = String::new();
        Json::Obj(checks[index].detail.clone()).write(&mut rendered);
        rendered
    };
    assert!(render(0).contains("no contractual due date inferred"));
    assert!(render(1).contains("\"upper_inclusive\":null"));
    assert!(render(2).contains(&format!("\"open\":\"{}\"", i128::MAX)));
    assert!(render(2).contains("\"age_days\":30"));
    assert!(render(3).contains("\"live\":false"));
    assert!(render(4).contains(&format!("\"debits\":\"{}\"", i128::MAX)));
    assert!(render(5).contains("\"credits\":\"0\""));
}

#[test]
fn due_date_aging_renders_installments_unscheduled_reasons_and_history_once() {
    use crate::report::*;
    let item = VerifiedOpenItem {
        entry: 1,
        ordinal: 1,
        account: 9,
        unit_id: 1,
        debit: false,
        effective_date: 10,
        recorded_at: 3,
        original: 100,
        applied: 40,
        applied_out: 0,
        open: 60,
        applications: vec![VerifiedApplication {
            entry: 2,
            ordinal: 0,
            amount: 40,
            recorded_at: 4,
            live: true,
        }],
    };
    let mut disputed = item.clone();
    disputed.entry = 3;
    disputed.original = i128::MAX;
    disputed.applied = 0;
    disputed.open = i128::MAX;
    disputed.applications.clear();
    let report = VerifiedDueDateAging {
        book_id: [3; 16],
        known_at: 9,
        effective_through: 40,
        account_filter: Some(9),
        source_certificate_digest: [4; 32],
        bands: vec![
            VerifiedAgingBand {
                lower_inclusive: 0,
                upper_inclusive: Some(0),
            },
            VerifiedAgingBand {
                lower_inclusive: 1,
                upper_inclusive: None,
            },
        ],
        items: vec![
            VerifiedDueDateAgedItem {
                item: item.clone(),
                due_date: 60,
                open: 50,
                days_past_due: 0,
                bucket: 0,
            },
            VerifiedDueDateAgedItem {
                item,
                due_date: 30,
                open: 10,
                days_past_due: 10,
                bucket: 1,
            },
        ],
        cells: vec![],
        totals: vec![VerifiedAgingTotal {
            account: 9,
            unit_id: 1,
            amounts: VerifiedAgingAmounts {
                debits: 0,
                credits: 60,
                item_count: 2,
            },
        }],
        unscheduled: vec![VerifiedUnscheduledItem {
            item: disputed,
            reason: VerifiedUnscheduled::Disputed { reason_code: 9 },
        }],
        unscheduled_totals: vec![VerifiedAgingTotal {
            account: 9,
            unit_id: 1,
            amounts: VerifiedAgingAmounts {
                debits: 0,
                credits: i128::MAX,
                item_count: 1,
            },
        }],
    };
    let checks = due_date_aging_checks(&report);
    assert_eq!(
        checks
            .iter()
            .filter(|c| c.name == "due_date_aging_application")
            .count(),
        1
    );
    let render = |name: &str| {
        let mut rendered = String::new();
        for check in checks.iter().filter(|c| c.name == name) {
            Json::Obj(check.detail.clone()).write(&mut rendered);
        }
        rendered
    };
    assert!(render("due_date_aging_parameters").contains("no inferred maturity"));
    assert!(render("due_date_aging_item").contains("\"days_past_due\":10"));
    assert!(render("due_date_aging_item").contains("\"item_open\":\"60\""));
    assert!(render("due_date_aging_item").contains("\"open\":\"10\""));
    assert!(render("due_date_aging_unscheduled").contains("\"reason\":\"disputed\""));
    assert!(render("due_date_aging_unscheduled").contains("\"reason_code\":9"));
    assert!(
        render("due_date_aging_unscheduled_total")
            .contains(&format!("\"credits\":\"{}\"", i128::MAX))
    );
}

#[test]
fn open_items_render_exact_amounts_and_undone_application_history() {
    let report = crate::report::VerifiedOpenItems {
        account_filter: Some(9),
        accounts: std::collections::BTreeMap::new(),
        items: vec![crate::report::VerifiedOpenItem {
            entry: 1,
            ordinal: 0,
            account: 9,
            unit_id: 1,
            debit: true,
            effective_date: 10,
            recorded_at: 3,
            original: i128::MAX,
            applied: 0,
            applied_out: 0,
            open: i128::MAX,
            applications: vec![crate::report::VerifiedApplication {
                entry: 2,
                ordinal: 1,
                amount: 40,
                recorded_at: 4,
                live: false,
            }],
        }],
    };
    let checks = open_items_checks(&report);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        [
            "open_items_parameters",
            "open_item",
            "open_item_application"
        ]
    );
    let mut rendered = String::new();
    Json::Obj(checks[1].detail.clone()).write(&mut rendered);
    assert!(rendered.contains(&format!("\"open\":\"{}\"", i128::MAX)));
    rendered.clear();
    Json::Obj(checks[2].detail.clone()).write(&mut rendered);
    assert!(rendered.contains("\"live\":false"));
    assert!(rendered.contains("\"amount\":\"40\""));
}
use std::collections::BTreeMap;

const ACCUMULATOR: &str = include_str!("../../tests/fixtures/accumulator_v1.txt");
const CHECKPOINT: &str = include_str!("../../tests/fixtures/checkpoint_v1.txt");
const BUNDLE: &str = include_str!("../../tests/fixtures/bundle_v1.txt");

/// The pinned vectors as an in-memory file system (hex text, so the
/// tests also exercise `--hex`).
fn files() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for line in ACCUMULATOR
        .lines()
        .chain(CHECKPOINT.lines())
        .chain(BUNDLE.lines())
    {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let (name, hexed) = line.split_once(' ').unwrap();
        out.insert(name.to_string(), hexed.as_bytes().to_vec());
    }
    out
}

fn key_hex() -> String {
    String::from_utf8(files()["public_key"].clone()).unwrap()
}

fn run_with(args: &[&str], fs: &BTreeMap<String, Vec<u8>>) -> Output {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let read = |p: &str| {
        fs.get(p)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
    };
    run(&args, &read)
}

#[test]
fn bundle_recipient_can_require_its_own_account_interval() {
    let fs = files();
    let key = key_hex();
    // The frozen signed account vector selects account 16 over every i32 day.
    let first = i32::MIN.to_string();
    let last = i32::MAX.to_string();
    let verify = |file, account, from, to, key: &str, extra: &[&str]| {
        let mut args = vec![
            "bundle",
            file,
            "--key",
            key,
            "--account",
            account,
            "--from",
            from,
            "--to",
            to,
            "--hex",
            "--json",
        ];
        args.extend_from_slice(extra);
        run_with(&args, &fs)
    };
    let grade = |output: &Output, name, scope, result| {
        let clause = format!(r#""check":"{name}","scope":"{scope}","result":"{result}""#);
        assert!(
            output.stdout.contains(&clause),
            "missing {clause}: {}",
            output.stdout
        );
    };
    let right = verify("bundle_account", "0x10", &first, &last, &key, &[]);
    assert_eq!(right.exit, EXIT_VERIFIED, "{}", right.stdout);
    grade(&right, "recipient_scope", "scope_index_complete", "pass");
    assert!(right.stdout.contains(
        r#""account":"0x00000000000000000000000000000010","from":-2147483648,"to":2147483647"#
    ));

    for (file, account, from, to) in [
        ("bundle_account", "17", first.as_str(), last.as_str()),
        ("bundle_account", "16", "0", last.as_str()),
        ("bundle_account", "16", first.as_str(), "0"),
        ("bundle_prefix", "16", first.as_str(), last.as_str()),
        ("bundle_entries", "16", first.as_str(), last.as_str()),
    ] {
        let receipt = if file == "bundle_prefix" {
            &["--receipt", "receipt"][..]
        } else {
            &[]
        };
        let wrong = verify(file, account, from, to, &key, receipt);
        assert_eq!(wrong.exit, EXIT_FAILED, "{file}: {}", wrong.stdout);
        grade(&wrong, "recipient_scope", "scope_index_complete", "fail");
        assert_eq!(
            wrong.stdout.matches(r#""result":"fail""#).count(),
            1,
            "{}",
            wrong.stdout
        );
        grade(&wrong, "checkpoint", "signature", "pass");
        grade(&wrong, "manifest", "manifest", "pass");
        if file == "bundle_prefix" {
            grade(&wrong, "production_receipt", "production", "pass");
        }
    }
    let wrong_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let untrusted = verify("bundle_account", "16", &first, &last, wrong_key, &[]);
    assert_eq!(untrusted.exit, EXIT_FAILED, "{}", untrusted.stdout);
    grade(&untrusted, "checkpoint", "signature", "fail");
    grade(
        &untrusted,
        "recipient_scope",
        "scope_index_complete",
        "unrun",
    );
    let legacy = run_with(
        &["bundle", "bundle_account", "--hex", "--key", &key, "--json"],
        &fs,
    );
    assert_eq!(legacy.exit, EXIT_VERIFIED, "{}", legacy.stdout);
    assert!(!legacy.stdout.contains("recipient_scope"));

    for options in [
        &["--account", "16"][..],
        &["--from", "0", "--to", "1"],
        &["--account", "16", "--to", "1"],
        &["--account", "16", "--from", "0"],
        &["--account", "0x+1", "--from", "0", "--to", "1"],
        &["--account", "16", "--from", "1", "--to", "0"],
        &["--account", "16", "--from", "day", "--to", "1"],
        &["--account", "16", "--from", "0", "--to", "2147483648"],
        &["--account", "16", "--from", "0", "--to", "1", "--from=0"],
    ] {
        let mut args = vec![
            "bundle",
            "unopened",
            "--key",
            &key,
            "--receipt",
            "also-unopened",
        ];
        args.extend_from_slice(options);
        let args = args.into_iter().map(String::from).collect::<Vec<_>>();
        let out = run(&args, &|file| panic!("usage read {file} for {options:?}"));
        assert_eq!(out.exit, EXIT_USAGE, "{options:?}: {}", out.stderr);
    }
}

#[test]
fn an_incomplete_or_malformed_ads_selection_refuses_before_reading_the_package() {
    let key = key_hex();
    let pin = "00".repeat(32);
    for flags in [
        &["--account", "1000"][..],
        &["--through", "20543"],
        &["--expect-checkpoint", &pin],
        &["--through", "today", "--expect-checkpoint", &pin],
        &["--through", "20543", "--expect-checkpoint", "xyz"],
        &["--expect-turnover", "USD:1:1"],
        &[
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            "EUR:1:1",
        ],
        &[
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            "USD:1:-1",
        ],
        &[
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            "USD:1.00:1",
        ],
        &[
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            "USD:0:340282366920938463463374607431768211456",
        ],
        &[
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            "USD:1:1",
            "--expect-turnover",
            "USD:1:1",
        ],
        &["--unit-definition", "USD:2"],
        &["--unit-definition", "0::2"],
        &["--unit-definition", "0:USD:39"],
        &[
            "--unit-definition",
            "0:USD:2",
            "--unit-definition",
            "0:EUR:2",
        ],
        &[
            "--unit-definition",
            "0:USD:2",
            "--unit-definition",
            "1:USD:0",
        ],
    ] {
        for command in ["ads", "saft"] {
            let mut args = vec![command, "unopened", "--key", &key];
            args.extend_from_slice(flags);
            let args = args.into_iter().map(String::from).collect::<Vec<_>>();
            let out = run(&args, &|file| panic!("read {file} for {flags:?}"));
            assert_eq!(out.exit, EXIT_USAGE, "{}", out.stderr);
        }
    }
}

#[test]
fn extract_dimension_coverage_is_explicit_in_json_and_human_reports() {
    // This tests presentation of the report's coverage field. The frozen
    // signed bundle supplies an authentic bundle report, not new goldens.
    let fs = files();
    let bytes = unhex(std::str::from_utf8(&fs["bundle_prefix"]).unwrap()).unwrap();
    let trusted = key(&key_hex()).unwrap_or_else(|_| panic!("pinned key is malformed"));
    let bundle = verify_bundle(&bytes, &[trusted], None).unwrap();
    assert!(bundle.verified());
    let mut extract = AdsReport::new(bundle, "2026-03-31".into(), Some(7));
    for (coverage, expected, label) in [
        (None, "null", "not_authenticated"),
        (Some(2), "2", "complete_native_leg_identities"),
        (Some(0), "0", "complete_native_leg_identities"),
    ] {
        extract.dimension_rows = coverage;
        let checks = ads_checks(&extract, "ads_extract");
        let json = report("ads", true, &checks).stdout;
        assert!(
            json.contains(&format!("\"dimension_rows\":{expected}")),
            "{json}"
        );
        assert!(
            json.contains(&format!("\"dimension_coverage\":\"{label}\"")),
            "{json}"
        );
        let human = report("ads", false, &checks).stdout;
        assert!(
            human.contains(&format!("dimension_rows: {expected}")),
            "{human}"
        );
        assert!(human.contains(label), "{human}");
    }
}

/// `bundle` grades every predicate: the pinned bundles verify with the
/// pinned key, the prefix bundle with its receipt; a receipt over
/// another bundle fails only its own check; another key fails the
/// checkpoint and leaves what rests on it unrun (exit 8); a missing key
/// and `--receipt` on another command are usage (exit 2).
#[test]
fn bundles_are_graded_predicate_by_predicate() {
    let fs = files();
    let key = key_hex();
    for name in ["bundle_prefix", "bundle_account", "bundle_entries"] {
        let out = run_with(&["bundle", name, "--key", &key, "--hex", "--json"], &fs);
        assert_eq!(out.exit, 0, "{name}: {}", out.stdout);
        assert!(
            out.stdout.contains("\"verdict\":\"verified\""),
            "{}",
            out.stdout
        );
    }
    let with_receipt: [&str; 7] = [
        "bundle",
        "bundle_prefix",
        "--key",
        &key,
        "--receipt",
        "receipt",
        "--hex",
    ];
    let out = run_with(&with_receipt, &fs);
    assert_eq!(out.exit, 0, "{}", out.stdout);
    assert!(
        out.stdout.contains("PASS production_receipt (production)"),
        "{}",
        out.stdout
    );
    let mut elsewhere = with_receipt;
    elsewhere[1] = "bundle_account";
    let out = run_with(&elsewhere, &fs);
    assert_eq!(out.exit, 8);
    assert_eq!(out.stdout.matches("FAIL ").count(), 1, "{}", out.stdout);
    assert!(
        out.stdout.contains("FAIL production_receipt"),
        "{}",
        out.stdout
    );
    let other = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let out = run_with(
        &[
            "bundle",
            "bundle_entries",
            "--key",
            other,
            "--hex",
            "--json",
        ],
        &fs,
    );
    assert_eq!(out.exit, 8);
    assert!(
        out.stdout.contains("\"result\":\"unrun\""),
        "{}",
        out.stdout
    );
    assert_eq!(run_with(&["bundle", "bundle_prefix", "--hex"], &fs).exit, 2);
    let out = run_with(
        &[
            "checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--receipt",
            "receipt",
            "--hex",
        ],
        &fs,
    );
    assert_eq!(out.exit, 2);
    assert!(
        out.stderr
            .contains("`--receipt` does not apply to `checkpoint`"),
        "{}",
        out.stderr
    );
}

#[test]
fn help_is_exit_zero_and_names_every_command() {
    for args in [&[][..], &["--help"][..], &["help"][..]] {
        let out = run_with(args, &files());
        assert_eq!(out.exit, 0);
        for c in COMMANDS {
            assert!(out.stdout.contains(c), "{c}");
        }
    }
}

/// Every command over the pinned vectors verifies, in both modes, and
/// the JSON report is one deterministic line naming each check's scope.
#[test]
fn the_pinned_vectors_verify_through_every_command() {
    let fs = files();
    let key = key_hex();
    let cases: Vec<Vec<&str>> = vec![
        vec!["state", "state"],
        vec!["checkpoint", "checkpoint", "--key", &key],
        vec![
            "inclusion",
            "inclusion",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
        ],
        vec![
            "prefix",
            "prefix",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
        ],
        vec![
            "balance",
            "balance",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
        ],
        vec![
            "scope",
            "scope",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--account",
            "0x10",
            "--from",
            "20527",
            "--to",
            "20527",
            "--prefix",
            "prefix",
        ],
        vec![
            "scope",
            "scope_empty",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--account",
            "32",
            "--from",
            "20528",
            "--to",
            "20600",
        ],
    ];
    for case in cases {
        let mut args = case.clone();
        args.push("--hex");
        let text = run_with(&args, &fs);
        assert_eq!(text.exit, 0, "{case:?}: {}{}", text.stdout, text.stderr);
        assert!(text.stdout.contains("VERIFIED"), "{}", text.stdout);
        args.push("--json");
        let json = run_with(&args, &fs);
        assert_eq!(json.exit, 0, "{case:?}");
        assert!(
            json.stdout.starts_with("{\"v\":1,\"tool\":\"fa-verify\""),
            "{}",
            json.stdout
        );
        assert!(json.stdout.contains("\"verdict\":\"verified\""));
        assert_eq!(json.stdout.lines().count(), 1);
        assert_eq!(run_with(&args, &fs), json, "deterministic");
    }
    let scope = run_with(
        &[
            "scope",
            "scope",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--account",
            "0x10",
            "--from",
            "20527",
            "--to",
            "20527",
            "--prefix",
            "prefix",
            "--hex",
            "--json",
        ],
        &fs,
    );
    assert!(scope.stdout.contains("\"scope\":\"scope_index_complete\""));
    assert!(scope.stdout.contains("recomputed from the complete prefix"));
    let balance = run_with(
        &[
            "balance",
            "balance",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--hex",
            "--json",
        ],
        &fs,
    );
    assert!(balance.stdout.contains("\"scope\":\"membership_only\""));
}

#[test]
fn report_expectation_is_a_digest_and_invalid_syntax_precedes_io() {
    let key = key_hex();
    // This digest is a small-order curve encoding. Digests are not keys:
    // successful syntax admission must reach the nonexistent bundle file.
    let digest = "00".repeat(32);
    let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
    let args = [
        "report", "missing", "--key", &key, "--expect", &digest, "--json",
    ]
    .map(str::to_string);
    assert_eq!(run(&args, &missing).exit, EXIT_IO);
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
        panic!("invalid report digest must refuse before any file read")
    };
    let malformed = [
        "report",
        "missing",
        "--key",
        &key,
        "--expect",
        "not-a-digest",
    ]
    .map(str::to_string);
    assert_eq!(run(&malformed, &no_read).exit, EXIT_USAGE);
}

#[test]
fn report_maturity_pins_are_unique_and_checked_before_io() {
    let key = key_hex();
    let oid = "1a".repeat(32);
    let first = format!("{oid}:-1");
    let other = format!("{}:2", "03".repeat(32));
    let args = |second: &str| {
        [
            "report",
            "missing",
            "--key",
            &key,
            "--pin-maturity",
            &first,
            "--pin-maturity",
            second,
        ]
        .map(str::to_string)
    };
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> { panic!("unexpected file access") };
    for bad in [
        &first,
        &format!("{oid}:2"),
        &format!("{}:2147483648", "03".repeat(32)),
        "bad:4",
    ] {
        assert_eq!(run(&args(bad), &no_read).exit, EXIT_USAGE, "{bad}");
    }
    let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
    assert_eq!(run(&args(&other), &missing).exit, EXIT_IO);
}

#[test]
fn report_installment_pins_are_checked_before_io_and_cannot_alias_maturity_pins() {
    let key = key_hex();
    let entry = format!("{:032x}", 3);
    let first = format!("{entry}:1:-1:1:-:200");
    let args = |flag: &str, second: &str| {
        [
            "report",
            "missing",
            "--key",
            &key,
            "--pin-installment",
            &first,
            flag,
            second,
        ]
        .map(str::to_string)
    };
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> { panic!("unexpected file access") };
    for bad in [
        first.clone(),
        format!("{entry}:1:-1:2:-:201"),
        format!("{entry}:1:2:1:-:0"),
        format!("{entry}:1:2:1:-:-1"),
        format!("{entry}:1:2:1:-:1:0"),
        format!("{entry}:1:2:1:bad:1"),
        format!("{entry}:1:2:4294967296:-:1"),
        format!("{entry}:1:2147483648:1:-:1"),
        format!("{entry}:65536:2:1:-:1"),
        format!("{entry}:1:2:1:-"),
        "bad:1:2:1:-:1".to_owned(),
    ] {
        assert_eq!(
            run(&args("--pin-installment", &bad), &no_read).exit,
            EXIT_USAGE,
            "{bad}"
        );
    }
    let oid = crate::solvency::installment_oid(3, 1, -1);
    let maturity = format!("{}:-1", hex(&oid));
    assert_eq!(
        run(&args("--pin-maturity", &maturity), &no_read).exit,
        EXIT_USAGE
    );
    let valid = format!("{entry}:1:2:1:{entry}:{}", i128::MAX);
    let pins =
        super::solvency::report_pins(&parse(&args("--pin-installment", &valid)).unwrap()).unwrap();
    assert_eq!(pins.len(), 2);
    let pin = pins[&crate::solvency::installment_oid(3, 1, 2)]
        .installment
        .unwrap();
    assert_eq!((pin.unit, pin.entity, pin.unpaid), (1, Some(3), i128::MAX));
}

#[test]
fn recipient_instant_usage_is_checked_before_io() {
    let key = key_hex();
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> { panic!("unexpected file access") };
    for value in [
        "",
        "-1",
        "+1",
        "1.0",
        "2026-01-01T00:00:00Z",
        "18446744073709551616",
    ] {
        let args =
            ["report", "missing", "--key", &key, "--expect-utc-ns", value].map(str::to_string);
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE, "{value}");
    }
    for args in [
        vec![
            "report",
            "missing",
            "--expect-utc-ns",
            "42",
            "--expect-utc-ns=42",
        ],
        vec!["bundle", "missing", "--expect-utc-ns", "42"],
    ] {
        let args = args.into_iter().map(str::to_string).collect::<Vec<_>>();
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
    }
    assert_eq!(expected_report_instant("0").unwrap(), 0);
    assert_eq!(
        expected_report_instant("18446744073709551615").unwrap(),
        u64::MAX
    );
}

#[test]
fn equity_diff_request_input_preserves_digest_pin_and_refuses_conflicting_profiles() {
    let key = key_hex();
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
        panic!("conflicting equity request profiles must refuse before file I/O")
    };
    for extra in [
        ["--units", "0"],
        ["--base-unit", "1"],
        ["--view", "detail"],
        ["--equity-diff-request", "again"],
    ] {
        let args = [
            "report",
            "missing",
            "--key",
            &key,
            "--equity-diff-request",
            "request",
            extra[0],
            extra[1],
        ]
        .map(str::to_string);
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
    }
    let args = [
        "report",
        "missing",
        "--key",
        &key,
        "--equity-diff-request",
        "request",
        "--expect",
        &"00".repeat(32),
    ]
    .map(str::to_string);
    let malformed = |path: &str| {
        assert_eq!(path, "request");
        Ok(b"a bundle is not an independent accounting question".to_vec())
    };
    assert_eq!(run(&args, &malformed).exit, EXIT_USAGE);
    let expected = crate::report::EquityRollForwardDiffRequest {
        before: 7,
        after: 8,
        label: "Equity".into(),
        effective_from: 10,
        effective_through: 20,
        units: vec![1],
        issuance_accounts: vec![30],
        distribution_accounts: vec![31],
    }
    .canonical_bytes()
    .unwrap();
    let files = |path: &str| {
        if path == "request" {
            Ok(expected.clone())
        } else {
            assert_eq!(path, "missing");
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"))
        }
    };
    assert_eq!(run(&args, &files).exit, EXIT_IO);
}

#[test]
fn equity_diff_rendering_preserves_exact_amounts_source_sides_and_case_scope() {
    use crate::report::{
        EquityActivityKind, EquityMovement, EquityRollForwardDiffLine, EquityRollForwardDiffUnit,
        VerifiedEquityRollForward, VerifiedEquityRollForwardDiff,
    };
    let before = VerifiedEquityRollForward {
        format_version: 2,
        book_id: [7; 16],
        known_at: 7,
        label: "Equity".into(),
        effective_from: 10,
        effective_through: 20,
        source_certificate_digest: [1; 32],
        issuance_accounts: vec![30],
        distribution_accounts: vec![31],
        accounts: vec![],
        units: vec![],
        movements: vec![],
    };
    let mut after = before.clone();
    after.known_at = 8;
    after.movements.push(EquityMovement {
        entry_digest: [4; 32],
        leg_index: 0,
        recorded_seq: 8,
        effective_day: 10,
        class: 15,
        kind: EquityActivityKind::PriorPeriodAdjustment,
        account_id: 30,
        unit_id: 1,
        debits: 80,
        credits: 0,
        case_ordinal: Some(7),
        relates_to: Some(("cy".into(), "FY2025".into())),
    });
    let comparison = VerifiedEquityRollForwardDiff {
        before,
        after,
        before_digest: [2; 32],
        after_digest: [3; 32],
        units: vec![EquityRollForwardDiffUnit {
            unit_id: 1,
            lines: vec![EquityRollForwardDiffLine {
                code: "prior_period_adjustments",
                before: 0,
                after: -80,
                delta: -80,
            }],
        }],
    };
    let output = report("report", true, &equity_diff_checks(&comparison));
    assert_eq!(output.exit, EXIT_VERIFIED);
    for expected in [
        "equity_diff_parameters",
        "\"independent_request_matched\":true",
        "\"economic_treatment_verified\":false",
        "\"approval_admission_verified\":false",
        "\"comparison_side\":\"before\"",
        "\"comparison_side\":\"after\"",
        "\"delta\":\"-80\"",
        "\"case_ordinal\":7",
        "FY2025",
    ] {
        assert!(
            output.stdout.contains(expected),
            "{expected}: {}",
            output.stdout
        );
    }
}

#[test]
fn general_ledger_detail_view_syntax_precedes_io_and_source_failure_emits_no_detail() {
    let key = key_hex();
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
        panic!("invalid detail arguments must refuse before any file read")
    };
    for arguments in [
        vec!["report", "missing", "--key", &key, "--view", "summary"],
        vec!["report", "missing", "--key", &key, "--view", ""],
        vec!["report", "missing", "--key", &key, "--view"],
        vec![
            "report", "missing", "--key", &key, "--view", "detail", "--view", "detail",
        ],
        vec!["bundle", "missing", "--key", &key, "--view", "detail"],
    ] {
        let args: Vec<String> = arguments.into_iter().map(str::to_string).collect();
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
    }
    let args = [
        "report", "broken", "--key", &key, "--view", "detail", "--json",
    ]
    .map(str::to_string);
    let broken = |_: &str| Ok(b"not a report bundle".to_vec());
    let output = run(&args, &broken);
    assert_eq!(output.exit, EXIT_FAILED);
    assert!(!output.stdout.contains("general_ledger_detail"));
    assert!(!output.stdout.contains("general_ledger_cell"));
    assert!(!output.stdout.contains("detail_output_digest"));
}

#[test]
fn statement_unit_input_is_bounded_canonical_and_refused_before_io() {
    let key = key_hex();
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
        panic!("invalid statement unit parameters must refuse before file I/O")
    };
    for units in [
        "",
        ",",
        "0,",
        "0,,1",
        "1,0",
        "0,0",
        "-1",
        "+1",
        "1.0",
        "0, 1",
        "4294967296",
    ] {
        let args = [
            "report", "missing", "--key", &key, "--units", units, "--json",
        ]
        .map(str::to_string);
        let output = run(&args, &no_read);
        assert_eq!(output.exit, EXIT_USAGE, "{units}: {}", output.stdout);
    }
    for count in [4095, 4096] {
        let input = (0..count)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let parsed = statement_units(&input).unwrap_or_else(|_| panic!("valid boundary {count}"));
        assert_eq!(parsed.len(), count);
    }
    let oversized = (0..4097)
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let args = ["report", "missing", "--key", &key, "--units", &oversized].map(str::to_string);
    assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
    assert_eq!(
        statement_units("0,1,4294967295").unwrap_or_else(|_| panic!("u32 boundary")),
        vec![0, 1, u32::MAX]
    );
    let misplaced = ["bundle", "missing", "--key", &key, "--units", "0"].map(str::to_string);
    assert_eq!(run(&misplaced, &no_read).exit, EXIT_USAGE);
    let repeated = [
        "report", "missing", "--key", &key, "--units", "0", "--units", "1",
    ]
    .map(str::to_string);
    assert_eq!(run(&repeated, &no_read).exit, EXIT_USAGE);
    let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
    let valid = ["report", "missing", "--key", &key, "--units", "0,1"].map(str::to_string);
    assert_eq!(run(&valid, &missing).exit, EXIT_IO);
}

#[test]
fn statement_result_preserves_exact_columns_and_declares_unit_premise() {
    let statement = crate::report::VerifiedStatement {
        definition_name: "income-statement".into(),
        definition_version: 1,
        definition_digest: [7; 32],
        mappings: Vec::new(),
        kind: "IncomeStatement",
        columns: vec![
            crate::report::StatementColumn {
                label: "current".into(),
                periods: vec!["FY2026-P01".into()],
                effective_from: Some(20_454),
                effective_through: 20_484,
            },
            crate::report::StatementColumn {
                label: "comparative".into(),
                periods: vec!["FY2025-P01".into()],
                effective_from: Some(20_089),
                effective_through: 20_119,
            },
        ],
        lines: vec![crate::report::StatementLine {
            code: "income".into(),
            label: "Net income".into(),
            unit: 0,
            amounts: vec![i128::MAX, i128::MIN],
        }],
        units: vec![0, 1],
    };
    let checks = statement_checks(&statement, "recipient-supplied");
    let output = report("report", true, &checks);
    assert_eq!(output.exit, EXIT_VERIFIED);
    assert!(
        output
            .stdout
            .contains("\"unit_universe_source\":\"recipient-supplied\"")
    );
    assert!(
        output
            .stdout
            .contains("not authenticated by the checkpoint prefix")
    );
    assert!(
        output
            .stdout
            .contains("independent approval is not established")
    );
    assert!(output.stdout.contains("\"units\":[0,1]"));
    assert!(output.stdout.contains("\"label\":\"comparative\""));
    assert!(output.stdout.contains("\"periods\":[\"FY2025-P01\"]"));
    assert!(output.stdout.contains(&format!(
        "\"amounts\":[\"{}\",\"{}\"]",
        i128::MAX,
        i128::MIN
    )));
    let human = report("report", false, &checks);
    assert!(human.stdout.contains("statement_line (recomputation)"));
    assert!(human.stdout.contains("recipient-supplied"));
    assert!(human.stdout.contains(&i128::MIN.to_string()));
}

#[test]
fn lot_base_unit_syntax_and_conflicting_profiles_are_refused_before_io() {
    let key = key_hex();
    let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
        panic!("invalid lot base expectation must refuse before file I/O")
    };
    for value in ["", "-1", "+1", "1.0", "1,2", " 1", "4294967296"] {
        let args = [
            "report",
            "missing",
            "--key",
            &key,
            "--base-unit",
            value,
            "--json",
        ]
        .map(str::to_string);
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE, "{value}");
    }
    for args in [
        vec!["bundle", "missing", "--key", &key, "--base-unit", "0"],
        vec![
            "report",
            "missing",
            "--key",
            &key,
            "--base-unit",
            "0",
            "--units",
            "0,1",
        ],
        vec![
            "report",
            "missing",
            "--key",
            &key,
            "--base-unit",
            "0",
            "--base-unit",
            "1",
        ],
    ] {
        assert_eq!(
            run(
                &args.into_iter().map(str::to_string).collect::<Vec<_>>(),
                &no_read
            )
            .exit,
            EXIT_USAGE
        );
    }
    let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
    for value in ["0", "4294967295"] {
        let args = ["report", "missing", "--key", &key, "--base-unit", value].map(str::to_string);
        assert_eq!(run(&args, &missing).exit, EXIT_IO);
    }
}

#[test]
fn lot_result_preserves_cost_only_relief_and_declares_the_base_premise() {
    use crate::report::{VerifiedLot, VerifiedLotAmount, VerifiedLotRelief, VerifiedLots};
    let amount = |unit, mantissa| VerifiedLotAmount { unit, mantissa };
    let schedule = VerifiedLots {
        book_id: [3; 16],
        known_at: 20,
        effective_through: Some(30),
        account: 7,
        account_code: "1400".into(),
        account_name: "Inventory".into(),
        base_unit: 0,
        dimensioned: false,
        source_certificate_digest: [5; 32],
        lots: vec![VerifiedLot {
            entry: 11,
            entry_digest: [9; 32],
            qty_ordinal: 0,
            cost_ordinal: 2,
            account: 7,
            dimensions: Vec::new(),
            debit: true,
            effective_date: 10,
            recorded_at: 3,
            original_quantity: amount(10, 10),
            relieved_quantity: amount(10, 10),
            open_quantity: amount(10, 0),
            original_cost: amount(0, 100),
            relieved_cost: amount(0, 60),
            open_cost: amount(0, 40),
            relieves: vec![VerifiedLotRelief {
                disposal_entry: 12,
                qty_ordinal: None,
                cost_ordinal: Some(2),
                quantity: amount(10, 0),
                cost: amount(0, 40),
                recorded_at: 6,
                live: false,
            }],
        }],
    };
    let checks = lots_checks(&schedule);
    assert_eq!(
        checks.iter().map(|check| check.name).collect::<Vec<_>>(),
        ["lots_parameters", "lot_row", "lot_relief"]
    );
    let output = report("report", true, &checks);
    assert_eq!(output.exit, EXIT_VERIFIED);
    for expected in [
        "\"base_unit_source\":\"recipient_expectation\"",
        "\"cost_flow_law_admission\":\"not_judged\"",
        "\"quantity_ordinal\":null",
        "\"quantity\":\"0\"",
        "\"cost\":\"40\"",
        "\"live\":false",
        "\"open_quantity\":\"0\"",
        "\"open_cost\":\"40\"",
    ] {
        assert!(
            output.stdout.contains(expected),
            "missing {expected}: {}",
            output.stdout
        );
    }
    assert!(!output.stdout.contains("\"dimensions\""));
    let mut attributed = schedule;
    attributed.dimensioned = true;
    attributed.lots[0].dimensions = vec![(2, 101), (4, 401)];
    let output = report("report", true, &lots_checks(&attributed));
    for expected in [
        "\"dimensioned\":true",
        "\"dimension_partition\":\"exact_complete_set\"",
        "\"dimensions\":[{\"kind\":2,\"value\":\"00000000000000000000000000000065\"},{\"kind\":4,\"value\":\"00000000000000000000000000000191\"}]",
    ] {
        assert!(output.stdout.contains(expected), "{}", output.stdout);
    }
    attributed.lots.clear();
    let empty = report("report", true, &lots_checks(&attributed));
    assert!(empty.stdout.contains("\"dimensioned\":true"));
    assert!(empty.stdout.contains("\"lots\":0"));
}

/// A tampered artifact, an untrusted key, or a question the proof does
/// not answer each exit 8 with the failing check named; nothing about
/// the artifact ever exits 0 or 2 then.
#[test]
fn tampered_artifacts_and_wrong_questions_exit_8() {
    let key = key_hex();
    let mut fs = files();
    let flip = |fs: &mut BTreeMap<String, Vec<u8>>, name: &str, at: usize| {
        let v = fs.get_mut(name).unwrap();
        v[at] = if v[at] == b'0' { b'1' } else { b'0' };
    };
    flip(&mut fs, "checkpoint", 200);
    let out = run_with(
        &[
            "prefix",
            "prefix",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--hex",
            "--json",
        ],
        &fs,
    );
    assert_eq!(out.exit, 8, "{}", out.stdout);
    assert!(out.stdout.contains("\"verdict\":\"failed\""));
    assert!(
        out.stdout
            .contains("\"check\":\"checkpoint\",\"scope\":\"signature\",\"result\":\"fail\"")
    );

    let fs = files();
    // A valid key that did not sign (RFC 8032 TEST 1's public key).
    let other = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let out = run_with(&["checkpoint", "checkpoint", "--key", other, "--hex"], &fs);
    assert_eq!(out.exit, 8);
    assert!(
        out.stdout.contains("no signature by a key you trust"),
        "{}",
        out.stdout
    );
    // A key that cannot be trusted at all (the identity, a small-order
    // point) is refused at admission (ruling 3392), as usage.
    let identity = format!("01{}", "00".repeat(31));
    let out = run_with(
        &["checkpoint", "checkpoint", "--key", &identity, "--hex"],
        &fs,
    );
    assert_eq!(out.exit, 2, "{}", out.stderr);
    assert!(out.stderr.contains("small-order"), "{}", out.stderr);

    let mut fs = files();
    flip(&mut fs, "inclusion", 300);
    let out = run_with(
        &[
            "inclusion",
            "inclusion",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--hex",
        ],
        &fs,
    );
    assert_eq!(out.exit, 8, "{}", out.stdout);
    assert!(out.stdout.contains("PASS checkpoint") && out.stdout.contains("FAIL inclusion"));

    let fs = files();
    let out = run_with(
        &[
            "scope",
            "scope",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--account",
            "0x10",
            "--from",
            "20527",
            "--to",
            "20528",
            "--hex",
        ],
        &fs,
    );
    assert_eq!(out.exit, 8, "another question");
    assert!(
        out.stdout.contains("another scope than the one asked"),
        "{}",
        out.stdout
    );

    let out = run_with(
        &[
            "doc-commit",
            "state",
            "--kind",
            "1",
            "--expect",
            &"00".repeat(32),
            "--hex",
        ],
        &fs,
    );
    assert_eq!(out.exit, 8);
}

/// Usage errors exit 2, name what was wrong and how to fix it, and
/// suggest the closest command or flag.
#[test]
fn usage_errors_exit_2_and_name_the_fix() {
    let fs = files();
    let key = key_hex();
    let out = run_with(&["chekpoint", "checkpoint", "--key", &key], &fs);
    assert_eq!(out.exit, 2);
    assert!(
        out.stderr.contains("did you mean `checkpoint`?"),
        "{}",
        out.stderr
    );
    let out = run_with(&["checkpoint", "checkpoint", "--kye", &key], &fs);
    assert_eq!(out.exit, 2);
    assert!(
        out.stderr.contains("did you mean `--key`?"),
        "{}",
        out.stderr
    );
    let out = run_with(&["checkpoint", "checkpoint", "--hex"], &fs);
    assert_eq!(out.exit, 2);
    assert!(out.stderr.contains("--key"), "{}", out.stderr);
    let out = run_with(
        &[
            "prefix",
            "missing",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--hex",
            "--json",
        ],
        &fs,
    );
    assert_eq!(out.exit, 5, "an unreadable input is I/O (5), not usage");
    assert!(
        out.stdout.contains("\"verdict\":\"io_error\"")
            && out.stdout.contains("cannot read `missing`")
    );
    let out = run_with(
        &[
            "scope",
            "scope",
            "--checkpoint",
            "checkpoint",
            "--key",
            &key,
            "--hex",
        ],
        &fs,
    );
    assert_eq!(out.exit, 2, "a scope needs the caller's question");
    let out = run_with(&["state", "state"], &fs);
    assert_eq!(
        out.exit, 8,
        "hex text read as raw bytes does not decode: a verification failure"
    );
}

#[test]
fn numeric_audit_json_keeps_full_width_thresholds_and_monetary_results_exact() {
    use crate::report::{
        VerifiedProcedure, VerifiedProcedureFinding, VerifiedProcedureParameters,
        VerifiedProcedureStatistic,
    };
    let mut run = VerifiedProcedure {
        procedure: "numbers.threshold_splitting".into(),
        liquidity_envelopes: None,
        version: 1,
        book_id: [1; 16],
        known_at: 7,
        effective_through: None,
        parameters: VerifiedProcedureParameters::ThresholdSplitting {
            currency_iso4217: 840,
            floor: 1i128 << 100,
            min_count: 2,
            threshold: i128::MAX,
            window_days: u32::MAX,
        },
        population: 2,
        live_entries: 2,
        live_legs: 4,
        comparisons: 2,
        findings: vec![VerifiedProcedureFinding {
            entry: Some(11),
            severity: 3,
            statistic: VerifiedProcedureStatistic::SplitTotal {
                mantissa: i128::MAX,
                scale: 2,
                entries: vec![11, 12],
            },
            population: 2,
            narrative: "exact source observations".into(),
        }],
        parameters_digest: [2; 32],
        inputs_digest: [3; 32],
        findings_digest: [4; 32],
        policy_oid: [5; 32],
        decision_card: Vec::new(),
        decision_card_digest: [6; 32],
        calibration: crate::report::VerifiedProcedureCalibration::Uncalibrated,
        coverage: None,
    };
    let render = |run: &VerifiedProcedure| {
        let mut text = String::new();
        Json::List(procedure_checks(run).iter().map(Check::json).collect()).write(&mut text);
        text
    };
    let json = render(&run);
    assert!(json.contains(&format!("\"threshold\":\"{}\"", i128::MAX)));
    assert!(json.contains(&format!("\"floor\":\"{}\"", 1i128 << 100)));
    assert!(json.contains("\"window_days\":4294967295"));
    assert!(json.contains("\"min_count\":2"));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    assert!(json.contains("\"statistic\":\"split_total\""));
    assert!(json.contains("\"entries\":[\"0000000000000000000000000000000b\""));
    run.procedure = "graph.structuring".into();
    run.version = 2;
    run.parameters = VerifiedProcedureParameters::GraphStructuring {
        currency_iso4217: 840,
        floor: 0,
        min_count: 1,
        threshold: i128::MAX,
        window_days: u32::MAX,
    };
    run.findings[0].entry = None;
    run.findings[0].statistic = VerifiedProcedureStatistic::StructuredTransfers {
        from: 10,
        to: 20,
        unit: 1,
        entity: Some(30),
        transfers: 3,
        mantissa: i128::MAX,
        scale: 2,
        entries: vec![11, 12],
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"chain_mantissa\""));
    assert!(json.contains("\"from_account\":\"0000000000000000000000000000000a\""));
    assert!(json.contains("\"to_account\":\"00000000000000000000000000000014\""));
    assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
    assert!(json.contains("\"transfers\":3"));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    run.procedure = "graph.round_trips".into();
    run.parameters = VerifiedProcedureParameters::GraphRoundTrips {
        max_hops: 8,
        max_search_steps: 250_000,
        period_end_days: 7,
        window_days: 5,
    };
    run.findings[0].statistic = VerifiedProcedureStatistic::RoundTripCycle {
        hops: vec![(11, 10), (12, 20), (13, 40)],
        unit: 1,
        entity: Some(30),
        mantissa: i128::MAX,
        scale: 2,
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"round_trip_mantissa\""));
    assert!(json.contains("\"max_hops\":8"));
    assert!(json.contains("\"hop_count\":3"));
    assert!(json.contains("\"entries\":[\"0000000000000000000000000000000b\",\"0000000000000000000000000000000c\",\"0000000000000000000000000000000d\"]"));
    assert!(json.contains("\"accounts\":[\"0000000000000000000000000000000a\",\"00000000000000000000000000000014\",\"00000000000000000000000000000028\"]"));
    assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    run.procedure = "numbers.relative_size_factor".into();
    run.parameters = VerifiedProcedureParameters::RelativeSizeFactor {
        min_rsf_bps: 50_000,
        min_subset_size: 3,
    };
    run.findings[0].statistic = VerifiedProcedureStatistic::RelativeSizeFactor {
        basis_points: i128::MAX,
        largest_entry: 11,
        second_entry: 12,
        account: None,
    };
    let json = render(&run);
    assert!(json.contains("\"min_rsf_bps\":50000"));
    assert!(json.contains("\"account\":null"));
    assert!(json.contains("\"statistic\":\"rsf_bps\""));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    run.procedure = "solvency.balance_sheet_test".into();
    run.version = 3;
    run.parameters = VerifiedProcedureParameters::BalanceSheetSolvency {
        fair_value_haircut_bps: 2_500,
    };
    run.findings[0].severity = 4;
    run.findings[0].statistic = VerifiedProcedureStatistic::InsolvencyDeficit {
        unit: 1,
        amount: i128::MAX,
        scale: 2,
        accounts: vec![10, 20],
        entries: vec![11, 12],
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"insolvency_deficit\""));
    assert!(json.contains("\"fair_value_haircut_bps\":2500"));
    assert!(json.contains("\"severity\":\"critical\""));
    assert!(json.contains("\"unit\":1"));
    assert!(json.contains("\"scale\":2"));
    assert!(json.contains(
        "\"accounts\":[\"0000000000000000000000000000000a\",\"00000000000000000000000000000014\"]"
    ));
    assert!(json.contains(
        "\"entries\":[\"0000000000000000000000000000000b\",\"0000000000000000000000000000000c\"]"
    ));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    run.findings[0].statistic = VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
        unit: 1,
        entity: Some(30),
        amount: 3,
        scale: 2,
        accounts: vec![10, 20],
        entries: vec![11, 12],
        documents: vec![[7; 32]],
        instruments: vec![],
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"insolvency_deficit\""));
    assert!(json.contains("\"value\":\"3\""));
    assert!(json.contains("\"valuation_basis\":\"authenticated_account_schedule\""));
    assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
    assert!(json.contains(&format!("\"documents\":[\"{}\"]", "07".repeat(32))));
    let VerifiedProcedureStatistic::ValuedInsolvencyDeficit { instruments, .. } =
        &mut run.findings[0].statistic
    else {
        unreachable!()
    };
    instruments.push(31);
    let json = render(&run);
    assert!(json.contains("\"valuation_basis\":\"authenticated_instrument_schedule\""));
    assert!(json.contains("\"instruments\":[\"0000000000000000000000000000001f\"]"));

    run.procedure = "aging.inventory".into();
    run.parameters = VerifiedProcedureParameters::InventoryAging { stale_days: 90 };
    run.findings[0].severity = 3;
    run.findings[0].statistic = VerifiedProcedureStatistic::StaleInventory {
        account: 10,
        unit: 2,
        amount: 3,
        scale: 0,
        legs: vec![(11, 0), (12, 2)],
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"stale_inventory_balance\""));
    assert!(json.contains("\"stale_days\":90"));
    assert!(json.contains("\"unit\":2"));
    assert!(json.contains("\"scale\":0"));
    assert!(json.contains("\"account\":\"0000000000000000000000000000000a\""));
    assert!(json.contains("\"legs\":[{\"entry\":\"0000000000000000000000000000000b\",\"ordinal\":0},{\"entry\":\"0000000000000000000000000000000c\",\"ordinal\":2}]"));
    assert!(
        json.contains("\"value\":\"3\""),
        "even small whole-unit amounts stay strings"
    );
    run.procedure = "recon.intercompany".into();
    run.version = 3;
    run.parameters = VerifiedProcedureParameters::IntercompanyCoverage;
    run.findings[0].entry = Some(11);
    run.findings[0].severity = 4;
    run.findings[0].statistic = VerifiedProcedureStatistic::IntercompanyUndeclared {
        account: 10,
        ordinal: 256,
        unit: 0,
        amount: i128::MAX,
        scale: 2,
        period: Some("FY2026-P01".into()),
    };
    let json = render(&run);
    assert!(json.contains("\"statistic\":\"intercompany_undeclared\""));
    assert!(
        json.contains(
            "\"coverage_scope\":\"native declared pairs and live intercompany role legs\""
        )
    );
    assert!(json.contains("\"posting_admission\":\"not_judged\""));
    assert!(json.contains("\"ordinal\":256"));
    assert!(json.contains("\"period\":\"FY2026-P01\""));
    assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
}

#[test]
fn json_strings_are_escaped() {
    let mut out = String::new();
    Json::Str("a\"b\\c\nd\u{1}".into()).write(&mut out);
    assert_eq!(out, "\"a\\\"b\\\\c\\nd\\u0001\"");
    assert_eq!(distance("chekpoint", "checkpoint"), 1);
    assert_eq!(distance("--kye", "--key"), 1);
}
