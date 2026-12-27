//! Shared USD/CAD consolidation over supplied, explicitly pinned source folds.
#![forbid(unsafe_code)]

use fa::consolidation::multi_book::*;
use fa_concordat::{IntercompanyPairKind, OwnershipSpec};
use fa_journal::{FxRateDocument, FxRatePurpose, FxRateTerms};
use fa_model::{Id128, Oid};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::{RoundingLaw, UnitId, UnitRegistry};
use fa_statements::{Account, AccountBalance, Statement};
use fa_time::DateDay;

fn id(byte: u8) -> Id128 {
    Id128([byte; 16])
}
fn account(id: u128, code: &str, kind: u8) -> Account {
    Account {
        id,
        code: code.into(),
        name: code.into(),
        account_type: kind,
        is_leaf: true,
    }
}
fn row(account_id: u128, unit_id: u32, debits: i128, credits: i128) -> AccountBalance {
    AccountBalance {
        account_id,
        unit_id,
        debits,
        credits,
    }
}
fn mapping(pairs: &[(u128, u128)]) -> ChartMapping {
    ChartMapping {
        version: 1,
        entries: pairs
            .iter()
            .map(|&(source_account_id, group_account_id)| AccountMapping {
                source_account_id,
                group_account_id,
            })
            .collect(),
    }
}
fn date(month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(2026, month, day).unwrap()
}
fn rate(
    units: &UnitRegistry,
    num: u128,
    den: u128,
    at: DateDay,
    purpose: FxRatePurpose,
) -> FxRateDocument {
    FxRateDocument::new(
        FxRateTerms {
            base_unit: units.lookup("USD").unwrap(),
            quote_unit: units.lookup("CAD").unwrap(),
            rate_num: num,
            rate_den: den,
            rounding: RoundingLaw::HalfEven,
        },
        at,
        1,
        purpose,
        "fixture-source",
    )
    .unwrap()
}
fn snapshot(book: u8, seq: u64) -> BookSnapshot {
    BookSnapshot {
        book_id: id(book),
        branch_id: Id128::TRUNK,
        known_at: seq,
        period: "2026-01".into(),
        effective_from: date(1, 1),
        effective_through: date(1, 31),
        source_digest: Oid([book; 32]),
    }
}
fn fixture() -> (
    UnitRegistry,
    MultiBookConsolidationInput,
    CurrentRateMemberTranslation,
) {
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    // USD parent owns 80% of CAD10,000 capital acquired at USD0.70/CAD.
    // CAD subsidiary has net assets12,000 and profit2,000. At closing0.75,
    // average0.72, historical0.70: net assets9,000 = capital7,000 + NI1,440 + CTA560.
    let input = MultiBookConsolidationInput {
        consolidation_book_id: id(9),
        branch_id: Id128::TRUNK,
        known_at: 25,
        period: "2026-01".into(),
        effective_from: date(1, 1),
        effective_through: date(1, 31),
        reporting_unit: usd,
        accounts: vec![
            account(1000, "Cash", 1),
            account(1300, "DueFrom", 1),
            account(1500, "Investment", 1),
            account(2000, "Payables", 2),
            account(2300, "DueTo", 2),
            account(3000, "Capital", 3),
            account(3100, "Retained", 3),
            account(3200, "NCI", 3),
            account(3300, "CTA", 3),
            account(3400, "Dividends", 3),
            account(4000, "Revenue", 4),
            account(5000, "Expense", 5),
            account(5900, "NCIIncome", 5),
        ],
        members: vec![
            BookMemberInput {
                entity_id: id(1),
                snapshot: snapshot(10, 120),
                functional_unit: usd,
                accounts: vec![
                    account(1, "Bank", 1),
                    account(2, "Investment", 1),
                    account(3, "Capital", 3),
                    account(7, "Loan", 1),
                ],
                mapping: mapping(&[(1, 1000), (2, 1500), (3, 3000), (7, 1300)]),
                stock: vec![
                    row(1, usd, 10000, 0),
                    row(2, usd, 5600, 0),
                    row(3, usd, 0, 15600),
                ],
                income: vec![],
                intercompany: vec![],
            },
            BookMemberInput {
                entity_id: id(2),
                snapshot: snapshot(20, 87),
                functional_unit: cad,
                accounts: vec![
                    account(1, "CAD-Bank", 1),
                    account(2, "AP", 2),
                    account(3, "Shares", 3),
                    account(4, "Retained", 3),
                    account(5, "Sales", 4),
                    account(6, "Costs", 5),
                    account(7, "Borrowing", 2),
                    account(8, "Dividends", 3),
                ],
                mapping: mapping(&[
                    (1, 1000),
                    (2, 2000),
                    (3, 3000),
                    (4, 3100),
                    (5, 4000),
                    (6, 5000),
                    (7, 2300),
                    (8, 3400),
                ]),
                stock: vec![
                    row(1, cad, 14000, 0),
                    row(2, cad, 0, 2000),
                    row(3, cad, 0, 10000),
                    row(5, cad, 0, 3000),
                    row(6, cad, 1000, 0),
                ],
                income: vec![row(5, cad, 0, 3000), row(6, cad, 1000, 0)],
                intercompany: vec![],
            },
        ],
        ownership: vec![OwnershipSpec {
            parent_entity: id(1),
            subsidiary_entity: id(2),
            ownership_bps: 8000,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        }],
    };
    let plan = CurrentRateMemberTranslation {
        entity_id: id(2),
        retained_earnings_account_id: 4,
        cta_account_id: 3300,
        income_close_state: IncomeCloseState::Unclosed,
        opening: TranslationOpening {
            source_digest: Oid([31; 32]),
            retained_earnings_functional_credit: 0,
            retained_earnings_reporting_credit: 0,
            cumulative_cta_credit: 0,
        },
        intercompany_opening: vec![],
        transaction_amounts: vec![],
        equity_layers: vec![EquityTranslationLayer {
            account_id: 3,
            historical_date: date(1, 1),
            activity_date: date(1, 1),
            net: -10000,
            dividend: false,
        }],
        closing_rate: rate(&units, 3, 4, date(1, 31), FxRatePurpose::PeriodClose),
        average_rate: rate(&units, 18, 25, date(1, 31), FxRatePurpose::PeriodAverage),
        historical_rates: vec![rate(&units, 7, 10, date(1, 1), FxRatePurpose::SpotClose)],
    };
    (units, input, plan)
}
fn dividend_fixture() -> (
    UnitRegistry,
    MultiBookConsolidationInput,
    CurrentRateMemberTranslation,
) {
    let (units, mut input, mut plan) = fixture();
    let cad = units.lookup("CAD").unwrap().0;
    input.members[1].stock[0].debits = 13000;
    input.members[1].stock.push(row(8, cad, 1000, 0));
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 8,
        historical_date: date(1, 20),
        activity_date: date(1, 20),
        net: 1000,
        dividend: true,
    });
    plan.historical_rates
        .push(rate(&units, 37, 50, date(1, 20), FxRatePurpose::SpotClose));
    (units, input, plan)
}

fn select_period(input: &mut MultiBookConsolidationInput, month: u8, last_day: u8) {
    input.period = format!("2026-{month:02}");
    input.effective_from = date(month, 1);
    input.effective_through = date(month, last_day);
    for member in &mut input.members {
        member.snapshot.period = input.period.clone();
        member.snapshot.effective_from = input.effective_from;
        member.snapshot.effective_through = input.effective_through;
        member.snapshot.known_at += 1;
    }
}

fn run(
    units: &UnitRegistry,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
) -> Result<TranslatedMultiBookRun, fa_concordat::ConcordatError> {
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    consolidate_multi_book_translated(
        &mut budget,
        input,
        plans,
        units,
        TranslatedConsolidationOptions::default(),
    )
    .map(|computed| computed.run)
}
fn value(statement: &Statement, code: &str) -> i128 {
    statement
        .lines
        .iter()
        .find(|line| line.code == code)
        .unwrap()
        .amounts[0]
}

#[test]
fn usd_cad_group_translates_before_eliminations_and_allocates_cta_to_nci() {
    let (units, input, plan) = fixture();
    let result = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let foreign = &result.translations[0];
    assert_eq!(foreign.statement.translated_net_income_reporting, 1440);
    assert_eq!(
        foreign.statement.cta_schedule.ending_cumulative_cta_credit,
        560
    );
    assert_eq!(foreign.statement.cta_schedule.period_net_income_spread, 60);
    assert_eq!(
        foreign.statement.cta_schedule.equity_and_dividend_spread,
        500
    );
    assert_eq!(foreign.ending_retained_earnings_functional_credit, 2000);
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 20500);
    assert_eq!(value(&result.group.run.balance_sheet, "liabilities"), 1500);
    assert_eq!(
        value(&result.group.run.balance_sheet, "total_equity"),
        19000
    );
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        1152
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1800
    );
    assert!(
        result
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(result.source_input_digest, input.digest().unwrap());
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    let audit = verify_translated_multi_book_run(
        &mut budget,
        &input,
        &[plan],
        &units,
        TranslatedConsolidationOptions::default(),
        &result,
    )
    .unwrap();
    assert_eq!(audit.run_digest, result.digest().unwrap());
}

fn adjusted_run(
    units: &UnitRegistry,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    adjustments: &GroupAdjustments,
) -> Result<TranslatedMultiBookRun, fa_concordat::ConcordatError> {
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    consolidate_multi_book_translated(
        &mut budget,
        input,
        plans,
        units,
        TranslatedConsolidationOptions {
            adjustments: Some(adjustments),
            closings: &[],
        },
    )
    .map(|computed| computed.run)
}

fn group_expense(input: &MultiBookConsolidationInput) -> GroupAdjustments {
    GroupAdjustments {
        snapshot: BookSnapshot {
            book_id: input.consolidation_book_id,
            branch_id: input.branch_id,
            known_at: input.known_at,
            period: input.period.clone(),
            effective_from: input.effective_from,
            effective_through: input.effective_through,
            source_digest: Oid([77; 32]),
        },
        members: vec![GroupAdjustmentMember {
            entity_id: input.members[1].entity_id,
            stock: vec![
                row(1000, input.reporting_unit, 0, 50),
                row(5000, input.reporting_unit, 50, 0),
            ],
            income: vec![row(5000, input.reporting_unit, 50, 0)],
        }],
    }
}

#[test]
fn usd_group_adjustments_follow_cad_translation_and_precede_nci_without_changing_cta() {
    let (units, input, plan) = fixture();
    let plans = std::slice::from_ref(&plan);
    let baseline = run(&units, &input, plans).unwrap();
    let adjustments = group_expense(&input);
    let output = adjusted_run(&units, &input, plans, &adjustments).unwrap();
    // The 50 USD expense is not multiplied by the CAD average/closing rates.
    // The 20% minority absorbs 10 USD, leaving 40 USD to controlling income.
    assert_eq!(value(&output.group.run.balance_sheet, "assets"), 20450);
    assert_eq!(value(&output.group.run.balance_sheet, "liabilities"), 1500);
    assert_eq!(
        value(&output.group.run.balance_sheet, "total_equity"),
        18950
    );
    assert_eq!(value(&output.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&output.group.run.income_statement, "net_income"),
        1112
    );
    assert_eq!(
        output.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1790
    );
    // Opening translation carry belongs to the foreign source book. Reporting
    // adjustments carry separately in the group's cumulative journal fold.
    assert_eq!(output.translations, baseline.translations);
    assert_eq!(
        output.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        560
    );
    assert_eq!(
        output.translation_plan_digest,
        baseline.translation_plan_digest
    );
    assert_ne!(output.source_input_digest, baseline.source_input_digest);
    assert_ne!(output.group.input_digest, baseline.group.input_digest);
    assert_eq!(
        output.source_input_digest,
        input.digest_with_adjustments(&adjustments).unwrap()
    );

    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    verify_translated_multi_book_run(
        &mut budget,
        &input,
        plans,
        &units,
        TranslatedConsolidationOptions {
            adjustments: Some(&adjustments),
            closings: &[],
        },
        &output,
    )
    .unwrap();
    let mut changed = adjustments;
    changed.snapshot.source_digest = Oid([78; 32]);
    let same_amounts = adjusted_run(&units, &input, plans, &changed).unwrap();
    assert_eq!(same_amounts.group.run, output.group.run);
    assert_ne!(same_amounts.digest().unwrap(), output.digest().unwrap());
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            plans,
            &units,
            TranslatedConsolidationOptions {
                adjustments: Some(&changed),
                closings: &[]
            },
            &output,
        )
        .is_err()
    );
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            plans,
            &units,
            TranslatedConsolidationOptions::default(),
            &output
        )
        .is_err()
    );
}

#[test]
fn translated_group_adjustments_refuse_foreign_units_and_manual_cta() {
    let (units, input, plan) = fixture();
    let plans = std::slice::from_ref(&plan);
    let mut adjustments = group_expense(&input);
    for row in adjustments.members[0].stock.iter_mut() {
        row.unit_id = units.lookup("CAD").unwrap().0;
    }
    adjustments.members[0].income[0].unit_id = units.lookup("CAD").unwrap().0;
    assert!(adjusted_run(&units, &input, plans, &adjustments).is_err());
    let mut adjustments = group_expense(&input);
    adjustments.members[0].stock[1].account_id = plan.cta_account_id;
    adjustments.members[0].income.clear();
    assert!(
        adjusted_run(&units, &input, plans, &adjustments)
            .unwrap_err()
            .to_string()
            .contains("source-derived CTA")
    );
    // A reversed manual CTA still has gross activity and must not disappear
    // merely because it would leave the financial result unchanged.
    adjustments.members[0].stock = vec![row(plan.cta_account_id, input.reporting_unit, 50, 50)];
    assert!(adjusted_run(&units, &input, plans, &adjustments).is_err());
}

#[test]
fn translation_carries_retained_earnings_and_reports_delta_cumulative_cta() {
    let (units, mut input, mut plan) = fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let cad = units.lookup("CAD").unwrap().0;
    input.period = "2026-02".into();
    input.effective_from = date(2, 1);
    input.effective_through = date(2, 28);
    for member in &mut input.members {
        member.snapshot.period = "Feb".into();
        member.snapshot.effective_from = input.effective_from;
        member.snapshot.effective_through = input.effective_through;
        member.snapshot.known_at += 1;
    }
    input.members[1].stock = vec![
        row(1, cad, 16000, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(4, cad, 0, 2000),
        row(5, cad, 0, 4000),
        row(6, cad, 2000, 0),
    ];
    input.members[1].income = vec![row(5, cad, 0, 4000), row(6, cad, 2000, 0)];
    plan.opening = TranslationOpening {
        source_digest: first.digest().unwrap(),
        retained_earnings_functional_credit: 2000,
        retained_earnings_reporting_credit: 1440,
        cumulative_cta_credit: 560,
    };
    plan.closing_rate = rate(&units, 4, 5, date(2, 28), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(&units, 39, 50, date(2, 28), FxRatePurpose::PeriodAverage);
    let second = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let cta = &second.translations[0].statement.cta_schedule;
    assert_eq!(cta.ending_cumulative_cta_credit, 1200);
    assert_eq!(cta.delta_cta_credit, 640);
    assert_eq!(cta.opening_net_assets_retranslation, 600);
    assert_eq!(cta.period_net_income_spread, 40);
    assert_eq!(
        second.translations[0]
            .statement
            .ending_retained_earnings_reporting,
        3000
    );
    assert_eq!(
        second.translations[0].ending_retained_earnings_functional_credit,
        4000
    );
    // The same complete history after Closing gives the same total equity and
    // income. Closing changes the equity/unclosed-earnings presentation only.
    input.members[1].stock = vec![
        row(1, cad, 16000, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(4, cad, 0, 4000),
        row(5, cad, 4000, 4000),
        row(6, cad, 2000, 2000),
    ];
    plan.income_close_state = IncomeCloseState::Closed;
    let closed = run(&units, &input, &[plan]).unwrap();
    assert_eq!(
        value(&closed.group.run.balance_sheet, "total_equity"),
        value(&second.group.run.balance_sheet, "total_equity")
    );
    assert_eq!(
        closed.group.run.income_statement,
        second.group.run.income_statement
    );
    assert_eq!(closed.translations[0].statement.cta_schedule, *cta);
}

#[test]
fn monthly_translation_carries_prior_unclosed_earnings_at_their_reporting_value() {
    let (units, mut input, mut plan) = fixture();
    let cad = units.lookup("CAD").unwrap().0;
    input.period = "2026-02".into();
    input.effective_from = date(2, 1);
    input.effective_through = date(2, 28);
    for member in &mut input.members {
        member.snapshot.effective_from = input.effective_from;
        member.snapshot.effective_through = input.effective_through;
    }
    // January never closed: stock carries both months, income only February.
    input.members[1].stock = vec![
        row(1, cad, 16000, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(5, cad, 0, 7000),
        row(6, cad, 3000, 0),
    ];
    input.members[1].income = vec![row(5, cad, 0, 4000), row(6, cad, 2000, 0)];
    plan.opening.retained_earnings_functional_credit = 2000;
    plan.opening.retained_earnings_reporting_credit = 1440;
    plan.opening.cumulative_cta_credit = 560;
    plan.closing_rate = rate(&units, 4, 5, date(2, 28), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(&units, 39, 50, date(2, 28), FxRatePurpose::PeriodAverage);
    let output = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(
        output.translations[0]
            .statement
            .translated_net_income_reporting,
        1560
    );
    assert_eq!(
        output.translations[0]
            .statement
            .ending_retained_earnings_reporting,
        3000
    );
    assert_eq!(
        output.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        1200
    );
    plan.opening.retained_earnings_functional_credit = 0;
    assert!(run(&units, &input, &[plan]).is_err());
}

#[test]
fn inactive_foreign_member_still_retains_its_snapshot_mapping_and_rate_evidence() {
    let (units, mut input, mut plan) = fixture();
    input.ownership.clear();
    input.members[1].stock.clear();
    input.members[1].income.clear();
    plan.equity_layers.clear();
    let output = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(
        output.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        0
    );
    assert_eq!(
        output.translations[0]
            .statement
            .translated_net_income_reporting,
        0
    );
    assert_eq!(output.group.members.len(), 2);
    let mut changed = input.clone();
    changed.members[1].snapshot.known_at += 1;
    assert_ne!(
        output.digest().unwrap(),
        run(&units, &changed, &[plan]).unwrap().digest().unwrap()
    );
}

#[test]
fn translated_cross_book_pairs_share_accounts_and_preserve_only_external_balances() {
    let (units, mut input, plan) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    input.members[0].stock[0].debits = 9250;
    input.members[0].stock.push(row(7, usd, 750, 0));
    input.members[1].stock[0].debits = 15000;
    input.members[1].stock.push(row(7, cad, 0, 1000));
    // Period A/R and A/P movements are valid source counterpart activity;
    // translation's income projection intentionally retains only P&L.
    input.members[0].income.push(row(7, usd, 750, 0));
    input.members[1].income.push(row(7, cad, 0, 1000));
    for (key, us, ca) in [("loan-a", 450, 600), ("loan-b", 300, 400)] {
        input.members[0]
            .intercompany
            .push(MemberIntercompanyContribution {
                pair_key: key.into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                account_id: 7,
                counterparty_entity: id(2),
                stock_net: us,
                income_net: us,
                valuation: None,
            });
        input.members[1]
            .intercompany
            .push(MemberIntercompanyContribution {
                pair_key: key.into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                account_id: 7,
                counterparty_entity: id(1),
                stock_net: -ca,
                income_net: -ca,
                valuation: None,
            });
    }
    let result = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(result.group.run.matched_pairs.len(), 2);
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 20500);
    assert_eq!(value(&result.group.run.balance_sheet, "liabilities"), 1500);
    input.members[0].intercompany[0].stock_net -= 1;
    assert!(
        run(&units, &input, &[plan])
            .unwrap_err()
            .to_string()
            .contains("loan-a")
    );
}

#[test]
fn fx_source_mapping_rate_and_opening_bindings_are_order_independent_and_tamper_sensitive() {
    let (units, input, plan) = fixture();
    let base = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let mut reordered = input.clone();
    reordered.members.reverse();
    reordered.accounts.reverse();
    for member in &mut reordered.members {
        member.accounts.reverse();
        member.mapping.entries.reverse();
        member.stock.reverse();
        member.income.reverse();
    }
    assert_eq!(
        run(&units, &reordered, std::slice::from_ref(&plan)).unwrap(),
        base
    );
    let mut changed = input.clone();
    changed.members[1].snapshot.known_at += 1;
    assert_ne!(
        run(&units, &changed, std::slice::from_ref(&plan))
            .unwrap()
            .digest()
            .unwrap(),
        base.digest().unwrap()
    );
    let mut revised = plan.clone();
    revised.closing_rate.source = "same-price-new-source".into();
    let new_source = run(&units, &input, &[revised]).unwrap();
    assert_eq!(
        new_source.group.run.balance_sheet,
        base.group.run.balance_sheet
    );
    assert_ne!(new_source.digest().unwrap(), base.digest().unwrap());
    let mut tampered = base.clone();
    tampered.translations[0]
        .statement
        .cta_schedule
        .delta_cta_credit += 1;
    assert_ne!(tampered.digest().unwrap(), base.digest().unwrap());
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            &[plan],
            &units,
            TranslatedConsolidationOptions::default(),
            &tampered
        )
        .is_err()
    );
}

#[test]
fn incomplete_equity_history_cannot_hide_offsetting_historical_layers() {
    let (units, mut input, mut plan) = fixture();
    let cad = units.lookup("CAD").unwrap().0;
    input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 3)
        .map(|row| {
            row.debits = 100;
            row.credits = 10100;
        })
        .unwrap();
    assert!(
        run(&units, &input, std::slice::from_ref(&plan))
            .unwrap_err()
            .to_string()
            .contains("complete gross")
    );
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 3,
        historical_date: date(1, 20),
        activity_date: date(1, 20),
        net: 100,
        dividend: false,
    });
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 3,
        historical_date: date(1, 1),
        activity_date: date(1, 1),
        net: -100,
        dividend: false,
    });
    plan.historical_rates
        .push(rate(&units, 4, 5, date(1, 20), FxRatePurpose::SpotClose));
    // Decrease and reissue100 at different historical rates changes capital
    // from7,000 to6,990. Adjust the parent's measured80% investment to5,592.
    input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 2)
        .unwrap()
        .debits = 5592;
    input.members[0].stock[0].debits = 10008;
    let result = run(&units, &input, &[plan]).unwrap();
    assert_eq!(
        result.translations[0]
            .statement
            .total_contributed_equity_reporting,
        6990
    );
    assert_eq!(
        result.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        570
    );
    assert_eq!(
        result.translations[0].statement.functional_unit,
        UnitId(cad)
    );
}

#[test]
fn missing_foreign_evidence_wrong_classification_and_stale_scope_refuse() {
    let (units, input, plan) = fixture();
    assert!(run(&units, &input, &[]).is_err());
    assert!(run(&units, &input, &[plan.clone(), plan.clone()]).is_err());
    let mut bad = plan.clone();
    bad.entity_id = id(1);
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.historical_rates.clear();
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.closing_rate.as_of = date(1, 30);
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.average_rate.purpose = FxRatePurpose::PeriodClose;
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.equity_layers[0].account_id = 5;
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.opening.retained_earnings_functional_credit = 1;
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.income_close_state = IncomeCloseState::Closed;
    assert!(run(&units, &input, &[bad]).is_err());
    let mut bad = plan.clone();
    bad.cta_account_id = 3000;
    assert!(run(&units, &input, &[bad]).is_err());
    let mut source = input.clone();
    source.members[1]
        .mapping
        .entries
        .retain(|map| map.source_account_id != 6);
    assert!(run(&units, &source, std::slice::from_ref(&plan)).is_err());
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(0, 0), 4096);
    assert!(
        consolidate_multi_book_translated(
            &mut budget,
            &input,
            &[plan],
            &units,
            TranslatedConsolidationOptions::default(),
        )
        .is_err()
    );
}

#[test]
fn translated_pair_and_external_remainder_round_separately_before_elimination() {
    let (units, mut input, mut plan) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    input.ownership.clear();
    plan.equity_layers.clear();
    input.members[0].stock = vec![row(1, usd, 0, 1), row(7, usd, 1, 0)];
    input.members[0].income.clear();
    input.members[1].stock = vec![row(1, cad, 3, 0), row(7, cad, 0, 3)];
    input.members[1].income.clear();
    input.members[0].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "rounded-loan".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        account_id: 7,
        counterparty_entity: id(2),
        stock_net: 1,
        income_net: 0,
        valuation: None,
    }];
    input.members[1].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "rounded-loan".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        account_id: 7,
        counterparty_entity: id(1),
        stock_net: -1,
        income_net: 0,
        valuation: None,
    }];

    // At USD0.75/CAD, the one-unit loan rounds to USD1 and the independent
    // two-unit external payable rounds to USD2. Rounding the whole CAD3 to
    // USD2 before subtracting the USD1 loan would lose one external unit.
    let result = run(&units, &input, &[plan]).unwrap();
    let translated = &result.translations[0].statement;
    assert_eq!(translated.total_assets_reporting, 2);
    assert_eq!(translated.total_liabilities_reporting, 3);
    assert_eq!(translated.translated_net_income_reporting, 0);
    assert_eq!(translated.cta_schedule.ending_cumulative_cta_credit, -1);
    assert_eq!(translated.cta_schedule.delta_cta_credit, -1);
    assert_eq!(result.group.run.matched_pairs.len(), 1);
    assert_eq!(result.group.run.eliminations.len(), 1);
    assert!(result.group.run.eliminations[0].is_balanced());
    assert_eq!(
        result.group.run.eliminations[0]
            .legs
            .iter()
            .map(|leg| (leg.account_id, leg.debits, leg.credits))
            .collect::<Vec<_>>(),
        vec![(1300, 0, 1), (2300, 1, 0)]
    );
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 1);
    assert_eq!(value(&result.group.run.balance_sheet, "liabilities"), 2);
    assert_eq!(value(&result.group.run.balance_sheet, "total_equity"), -1);
    assert_eq!(value(&result.group.run.balance_sheet, "balance_check"), 0);
}

#[test]
fn translated_retained_earnings_cannot_map_to_nci_or_eliminated_capital_even_when_opening_is_zero()
{
    let (units, input, plan) = fixture();
    assert_eq!(plan.opening.retained_earnings_functional_credit, 0);
    assert_eq!(plan.opening.retained_earnings_reporting_credit, 0);
    for target in [3200, 3000] {
        let mut changed = input.clone();
        changed.members[1]
            .mapping
            .entries
            .iter_mut()
            .find(|entry| entry.source_account_id == plan.retained_earnings_account_id)
            .unwrap()
            .group_account_id = target;
        let error = run(&units, &changed, std::slice::from_ref(&plan))
            .unwrap_err()
            .to_string();
        assert!(error.contains("retained earnings"), "{error}");
        assert!(
            error.contains("NCI") && error.contains("capital"),
            "{error}"
        );
    }
}

#[test]
fn foreign_unmapped_gross_activity_cannot_disappear_when_normalization_nets_it_to_zero() {
    let (units, input, plan) = fixture();
    let cad = units.lookup("CAD").unwrap().0;
    for stock in [true, false] {
        let mut changed = input.clone();
        let foreign = &mut changed.members[1];
        foreign.accounts.push(account(9, "UNMAPPED-FOREIGN", 1));
        let rows = if stock {
            &mut foreign.stock
        } else {
            &mut foreign.income
        };
        rows.push(row(9, cad, 7, 7));
        let error = run(&units, &changed, std::slice::from_ref(&plan))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unmapped"), "stock={stock}: {error}");
        assert!(error.contains("gross"), "stock={stock}: {error}");
    }
}

#[test]
fn dividends_use_their_historical_rate_and_reduce_retained_earnings_without_changing_income() {
    let (units, input, mut plan) = dividend_fixture();

    // Functional net assets are CAD11,000: USD8,250 at closing. Historical
    // capital is USD7,000, income USD1,440, dividend USD740. Hence retained
    // earnings are USD700 and CTA is 8,250 - 7,000 - 700 = USD550.
    let result = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let foreign = &result.translations[0];
    assert_eq!(foreign.statement.total_dividends_reporting, 740);
    assert_eq!(foreign.statement.translated_net_income_reporting, 1440);
    assert_eq!(foreign.statement.ending_retained_earnings_reporting, 700);
    assert_eq!(foreign.ending_retained_earnings_functional_credit, 1000);
    assert_eq!(
        foreign.statement.cta_schedule.ending_cumulative_cta_credit,
        550
    );
    assert_eq!(foreign.statement.cta_schedule.delta_cta_credit, 550);
    assert_eq!(foreign.statement.cta_schedule.period_net_income_spread, 60);
    assert_eq!(
        foreign.statement.cta_schedule.equity_and_dividend_spread,
        490
    );
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 19750);
    assert_eq!(value(&result.group.run.balance_sheet, "liabilities"), 1500);
    assert_eq!(
        value(&result.group.run.balance_sheet, "total_equity"),
        18250
    );
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        1152
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1650
    );
    assert_eq!(value(&result.group.run.balance_sheet, "balance_check"), 0);

    // A distinct movement date is authenticated by the adapter and bound by
    // the plan even when it remains in the same period as the declaration.
    let mut different_dividend_date = plan.clone();
    different_dividend_date.equity_layers[1].activity_date = date(1, 21);
    let moved = run(
        &units,
        &input,
        std::slice::from_ref(&different_dividend_date),
    )
    .unwrap();
    assert_eq!(moved.translations, result.translations);
    assert_ne!(
        moved.translation_plan_digest,
        result.translation_plan_digest
    );
    different_dividend_date.equity_layers[1].activity_date = date(2, 1);
    assert!(run(&units, &input, &[different_dividend_date]).is_err());

    // Closing and average rates cannot substitute for the dividend's date.
    plan.historical_rates.pop();
    assert!(run(&units, &input, &[plan]).is_err());
}

#[test]
fn historical_dividends_carry_once_across_closed_and_unclosed_income() {
    let (units, mut input, mut plan) = dividend_fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let cad = units.lookup("CAD").unwrap().0;
    select_period(&mut input, 2, 28);
    input.members[1].stock = vec![
        row(1, cad, 13600, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(5, cad, 0, 4000),
        row(6, cad, 1400, 0),
        row(8, cad, 1000, 0),
    ];
    input.members[1].income = vec![row(5, cad, 0, 1000), row(6, cad, 400, 0)];
    plan.opening = TranslationOpening {
        source_digest: first.digest().unwrap(),
        retained_earnings_functional_credit: first.translations[0]
            .ending_retained_earnings_functional_credit,
        retained_earnings_reporting_credit: first.translations[0]
            .statement
            .ending_retained_earnings_reporting,
        cumulative_cta_credit: first.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
    };
    plan.closing_rate = rate(&units, 4, 5, date(2, 28), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(&units, 39, 50, date(2, 28), FxRatePurpose::PeriodAverage);

    let second = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let foreign = &second.translations[0];
    // January's USD740 distribution is already in the USD700 opening.
    // February adds CAD600 * .78 = USD468, without translating it again.
    assert_eq!(foreign.ending_retained_earnings_functional_credit, 1600);
    assert_eq!(foreign.statement.prior_retained_earnings_reporting, 700);
    assert_eq!(foreign.statement.ending_retained_earnings_reporting, 1168);
    assert_eq!(foreign.statement.total_dividends_reporting, 0);
    assert_eq!(foreign.statement.translated_net_income_reporting, 468);
    assert!(!foreign.statement.lines.iter().any(|line| {
        matches!(
            line.kind,
            fa_registers::TranslationItemKind::Dividend { .. }
        )
    }));
    let cta = &foreign.statement.cta_schedule;
    assert_eq!(cta.ending_cumulative_cta_credit, 1112);
    assert_eq!(cta.delta_cta_credit, 562);
    assert_eq!(cta.opening_net_assets_retranslation, 550);
    assert_eq!(cta.period_net_income_spread, 12);
    assert_eq!(cta.equity_and_dividend_spread, 0);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        19280
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1856
    );

    // Closing income into retained earnings leaves the historical dividend
    // equity account intact and must preserve the exact translated economics.
    let mut closed_input = input.clone();
    closed_input.members[1].stock = vec![
        row(1, cad, 13600, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(4, cad, 0, 2600),
        row(5, cad, 4000, 4000),
        row(6, cad, 1400, 1400),
        row(8, cad, 1000, 0),
    ];
    let mut closed_plan = plan.clone();
    closed_plan.income_close_state = IncomeCloseState::Closed;
    let closed = run(&units, &closed_input, &[closed_plan]).unwrap();
    assert_eq!(closed.translations, second.translations);
    assert_eq!(
        closed.group.run.income_statement,
        second.group.run.income_statement
    );
    assert_eq!(
        value(&closed.group.run.balance_sheet, "total_equity"),
        value(&second.group.run.balance_sheet, "total_equity")
    );
    assert_eq!(value(&closed.group.run.balance_sheet, "balance_check"), 0);

    let mut missing_rate = plan.clone();
    missing_rate
        .historical_rates
        .retain(|rate| rate.as_of != date(1, 20));
    assert!(
        run(&units, &input, &[missing_rate])
            .unwrap_err()
            .to_string()
            .contains("prior dividend layers require their historical SpotClose")
    );
    let mut omitted = plan.clone();
    omitted.equity_layers.retain(|layer| !layer.dividend);
    assert!(
        run(&units, &input, &[omitted])
            .unwrap_err()
            .to_string()
            .contains("historical equity layers do not cover stock")
    );
    let mut wrong_opening = plan.clone();
    wrong_opening.opening.retained_earnings_functional_credit = 2000;
    assert!(
        run(&units, &input, &[wrong_opening])
            .unwrap_err()
            .to_string()
            .contains("do not reconcile to the opening carry")
    );
    let mut unmapped = input.clone();
    unmapped.members[1]
        .mapping
        .entries
        .retain(|entry| entry.source_account_id != 8);
    assert!(
        run(&units, &unmapped, &[plan])
            .unwrap_err()
            .to_string()
            .contains("unmapped")
    );
}

#[test]
fn dividend_reversals_keep_the_declaration_rate_and_their_movement_period() {
    let (units, mut input, mut plan) = dividend_fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let cad = units.lookup("CAD").unwrap().0;
    select_period(&mut input, 2, 28);
    input.members[1].stock = vec![
        row(1, cad, 14600, 0),
        row(2, cad, 0, 2000),
        row(3, cad, 0, 10000),
        row(5, cad, 0, 4000),
        row(6, cad, 1400, 0),
        row(8, cad, 1000, 1000),
    ];
    input.members[1].income = vec![row(5, cad, 0, 1000), row(6, cad, 400, 0)];
    plan.opening = TranslationOpening {
        source_digest: first.digest().unwrap(),
        retained_earnings_functional_credit: 1000,
        retained_earnings_reporting_credit: 700,
        cumulative_cta_credit: 550,
    };
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 8,
        historical_date: date(1, 20),
        activity_date: date(2, 15),
        net: -1000,
        dividend: true,
    });
    plan.closing_rate = rate(&units, 4, 5, date(2, 28), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(&units, 39, 50, date(2, 28), FxRatePurpose::PeriodAverage);
    let second = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let foreign = &second.translations[0];
    assert_eq!(foreign.statement.total_dividends_reporting, -740);
    assert_eq!(foreign.statement.translated_net_income_reporting, 468);
    assert_eq!(foreign.ending_retained_earnings_functional_credit, 2600);
    assert_eq!(foreign.statement.ending_retained_earnings_reporting, 1908);
    let dividends: Vec<_> = foreign
        .statement
        .lines
        .iter()
        .filter(|line| {
            matches!(
                line.kind,
                fa_registers::TranslationItemKind::Dividend { .. }
            )
        })
        .collect();
    assert_eq!(dividends.len(), 1, "only February's reversal is translated");
    assert_eq!(
        dividends[0].kind,
        fa_registers::TranslationItemKind::Dividend {
            declaration_date: date(1, 20)
        }
    );
    assert_eq!(dividends[0].side, fa_money::Side::Credit);
    assert_eq!(dividends[0].functional_amount.mantissa, 1000);
    assert_eq!(dividends[0].reporting_amount.mantissa, 740);
    let cta = &foreign.statement.cta_schedule;
    assert_eq!(cta.ending_cumulative_cta_credit, 1172);
    assert_eq!(cta.delta_cta_credit, 622);
    assert_eq!(cta.opening_net_assets_retranslation, 550);
    assert_eq!(cta.period_net_income_spread, 12);
    assert_eq!(cta.equity_and_dividend_spread, 60);
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);

    let mut moved = plan.clone();
    moved.equity_layers[2].activity_date = date(2, 16);
    let replay = run(&units, &input, &[moved]).unwrap();
    assert_eq!(replay.translations, second.translations);
    assert_ne!(
        replay.translation_plan_digest,
        second.translation_plan_digest
    );
    let mut redated = plan.clone();
    redated.equity_layers[2].historical_date = date(2, 15);
    assert!(run(&units, &input, &[redated]).is_err());

    // In March both original and reversal are historical: gross source remains
    // necessary, but neither is translated again. Net-zero layers cannot vanish.
    select_period(&mut input, 3, 31);
    input.members[1].income.clear();
    plan.opening = TranslationOpening {
        source_digest: second.digest().unwrap(),
        retained_earnings_functional_credit: foreign.ending_retained_earnings_functional_credit,
        retained_earnings_reporting_credit: foreign.statement.ending_retained_earnings_reporting,
        cumulative_cta_credit: cta.ending_cumulative_cta_credit,
    };
    plan.closing_rate = rate(&units, 17, 20, date(3, 31), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(&units, 83, 100, date(3, 31), FxRatePurpose::PeriodAverage);
    let third = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let ending = &third.translations[0].statement;
    assert_eq!(ending.total_dividends_reporting, 0);
    assert_eq!(ending.translated_net_income_reporting, 0);
    assert_eq!(ending.ending_retained_earnings_reporting, 1908);
    assert_eq!(ending.cta_schedule.ending_cumulative_cta_credit, 1802);
    assert_eq!(ending.cta_schedule.opening_net_assets_retranslation, 630);
    assert_eq!(ending.cta_schedule.equity_and_dividend_spread, 0);
    assert_eq!(value(&third.group.run.balance_sheet, "balance_check"), 0);

    plan.equity_layers.retain(|layer| !layer.dividend);
    assert!(
        run(&units, &input, &[plan])
            .unwrap_err()
            .to_string()
            .contains("complete gross stock population")
    );
}

#[test]
fn same_period_dividend_reversals_preserve_both_gross_historical_layers() {
    let (units, mut input, mut plan) = dividend_fixture();
    let cad = units.lookup("CAD").unwrap().0;
    input.members[1].stock[0].debits = 14000;
    *input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 8)
        .unwrap() = row(8, cad, 1000, 1000);
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 8,
        historical_date: date(1, 20),
        activity_date: date(1, 25),
        net: -1000,
        dividend: true,
    });
    let result = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let translated = &result.translations[0].statement;
    assert_eq!(translated.total_dividends_reporting, 0);
    assert_eq!(translated.ending_retained_earnings_reporting, 1440);
    assert_eq!(translated.cta_schedule.ending_cumulative_cta_credit, 560);
    assert_eq!(translated.cta_schedule.equity_and_dividend_spread, 500);
    assert_eq!(
        translated
            .lines
            .iter()
            .filter(|line| {
                matches!(
                    line.kind,
                    fa_registers::TranslationItemKind::Dividend { .. }
                )
            })
            .count(),
        2
    );
    plan.equity_layers.retain(|layer| !layer.dividend);
    assert!(
        run(&units, &input, &[plan])
            .unwrap_err()
            .to_string()
            .contains("complete gross stock population")
    );
}

#[test]
fn translated_receivable_payable_period_mismatch_refuses_even_when_stock_matches() {
    let (units, mut input, plan) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    input.members[0].stock[0].debits = 9250;
    input.members[0].stock.push(row(7, usd, 750, 0));
    input.members[1].stock[0].debits = 15000;
    input.members[1].stock.push(row(7, cad, 0, 1000));
    input.members[0].income.push(row(7, usd, 750, 0));
    input.members[1].income.push(row(7, cad, 0, 1000));
    input.members[0].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "timing-loan".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        account_id: 7,
        counterparty_entity: id(2),
        stock_net: 750,
        income_net: 750,
        valuation: None,
    }];
    input.members[1].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "timing-loan".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        account_id: 7,
        counterparty_entity: id(1),
        stock_net: -1000,
        income_net: -1000,
        valuation: None,
    }];
    let matching = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(matching.group.run.matched_pairs.len(), 1);
    assert_eq!(
        value(&matching.group.run.balance_sheet, "liabilities"),
        1500
    );

    // The cumulative CAD1,000 and USD750 still match exactly. Only CAD900
    // occurred in this period, however: its translated USD675 must not be
    // dropped merely because this account is outside the income statement.
    input.members[1]
        .income
        .iter_mut()
        .find(|row| row.account_id == 7)
        .unwrap()
        .credits = 900;
    input.members[1].intercompany[0].income_net = -900;
    let error = run(&units, &input, &[plan]).unwrap_err().to_string();
    assert!(error.contains("timing-loan"), "{error}");
    assert!(error.contains("750") && error.contains("675"), "{error}");
}

fn income_pair_fixture() -> (
    UnitRegistry,
    MultiBookConsolidationInput,
    CurrentRateMemberTranslation,
) {
    let (units, mut input, plan) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    input.members[0].accounts.push(account(8, "ServiceFee", 4));
    input.members[0].mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 4000,
    });
    input.members[0].stock[0].debits = 10720;
    input.members[0].stock.push(row(8, usd, 0, 720));
    input.members[0].income.push(row(8, usd, 0, 720));
    input.members[1].stock[0].debits = 13000;
    input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .debits = 2000;
    input.members[1]
        .income
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .debits = 2000;
    input.members[0].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "service-fee".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        account_id: 8,
        counterparty_entity: id(2),
        stock_net: -720,
        income_net: -720,
        valuation: None,
    }];
    input.members[1].intercompany = vec![MemberIntercompanyContribution {
        pair_key: "service-fee".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        account_id: 6,
        counterparty_entity: id(1),
        stock_net: 1000,
        income_net: 1000,
        valuation: None,
    }];
    (units, input, plan)
}

#[test]
fn foreign_revenue_expense_pairs_use_average_rates_and_refuse_mismatched_or_prior_period_contributions()
 {
    let (units, mut input, plan) = income_pair_fixture();
    let cad = units.lookup("CAD").unwrap().0;

    // The CAD1,000 fee translates to USD720 at the average0.72, not USD750
    // at closing0.75. Sub's remaining external profit is CAD2,000; after its
    // fee it earns CAD1,000 (USD720), of which NCI receives USD144. Group
    // external revenue2160 - external costs720 - NCI144 = income1296.
    let output = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let translated = &output.translations[0].statement;
    assert_eq!(translated.functional_unit, UnitId(cad));
    assert_eq!(translated.translated_net_income_reporting, 720);
    assert_eq!(translated.cta_schedule.ending_cumulative_cta_credit, 530);
    let pair = &output.group.run.matched_pairs[0];
    assert_eq!(pair.pair_code, "service-fee");
    assert_eq!((pair.entity_a_net, pair.entity_b_net), (-720, 720));
    assert!(pair.difference_leg.is_none());
    let elimination = output
        .group
        .run
        .income_eliminations
        .iter()
        .find(|entry| entry.code.contains("service-fee"))
        .unwrap();
    assert_eq!(
        elimination
            .legs
            .iter()
            .map(|leg| (leg.account_id, leg.debits, leg.credits))
            .collect::<Vec<_>>(),
        vec![(4000, 720, 0), (5000, 0, 720)]
    );
    assert!(elimination.is_balanced());
    assert_eq!(value(&output.group.run.income_statement, "revenue"), 2160);
    assert_eq!(value(&output.group.run.income_statement, "expense"), 864);
    assert_eq!(
        value(&output.group.run.income_statement, "net_income"),
        1296
    );
    assert_eq!(value(&output.group.run.balance_sheet, "assets"), 20470);
    assert_eq!(value(&output.group.run.balance_sheet, "liabilities"), 1500);
    assert_eq!(
        value(&output.group.run.balance_sheet, "total_equity"),
        18970
    );
    assert_eq!(value(&output.group.run.balance_sheet, "balance_check"), 0);

    // A fully balanced parent source measured at the closing equivalent
    // cannot make a revenue/expense pair match at the wrong registered rate.
    let mut wrong_rate = input.clone();
    wrong_rate.members[0].stock[0].debits = 10750;
    wrong_rate.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 8)
        .unwrap()
        .credits = 750;
    wrong_rate.members[0].income[0].credits = 750;
    wrong_rate.members[0].intercompany[0].stock_net = -750;
    wrong_rate.members[0].intercompany[0].income_net = -750;
    let error = run(&units, &wrong_rate, std::slice::from_ref(&plan))
        .unwrap_err()
        .to_string();
    assert!(error.contains("service-fee"), "{error}");
    assert!(error.contains("750") && error.contains("720"), "{error}");

    // A contribution carried from an earlier period cannot inherit this
    // period's average rate. Gross stock covers2,000, but the period's
    // contribution covers only1,000; the missing opening must be explicit.
    input.members[1].intercompany[0].stock_net = 2000;
    let error = run(&units, &input, &[plan]).unwrap_err().to_string();
    assert!(error.contains("service-fee"), "{error}");
    assert!(
        error.contains("retained prior-period translation attribution"),
        "{error}"
    );
}

fn carry_income_pair_to_february(
    units: &UnitRegistry,
    input: &mut MultiBookConsolidationInput,
    plan: &mut CurrentRateMemberTranslation,
    first: &TranslatedMultiBookRun,
) {
    input.period = "2026-02".into();
    input.effective_from = date(2, 1);
    input.effective_through = date(2, 28);
    for member in &mut input.members {
        member.snapshot.period.clone_from(&input.period);
        member.snapshot.effective_from = input.effective_from;
        member.snapshot.effective_through = input.effective_through;
        member.income.clear();
        for pair in &mut member.intercompany {
            pair.income_net = 0;
        }
    }
    let foreign = &first.translations[0];
    plan.opening = TranslationOpening {
        source_digest: first.digest().unwrap(),
        retained_earnings_functional_credit: foreign.ending_retained_earnings_functional_credit,
        retained_earnings_reporting_credit: foreign.statement.ending_retained_earnings_reporting,
        cumulative_cta_credit: foreign.statement.cta_schedule.ending_cumulative_cta_credit,
    };
    plan.intercompany_opening = foreign.intercompany_carry.clone();
    plan.closing_rate = rate(units, 4, 5, date(2, 28), FxRatePurpose::PeriodClose);
    plan.average_rate = rate(units, 19, 20, date(2, 28), FxRatePurpose::PeriodAverage);
}

#[test]
fn carried_income_pairs_eliminate_at_historical_reporting_value_without_reentering_income() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(
        first.translations[0].intercompany_carry,
        vec![IntercompanyTranslationCarry {
            pair_key: "service-fee".into(),
            account_id: 6,
            counterparty_entity: id(1),
            functional_net: 1000,
            reporting_net: 720,
        }]
    );
    carry_income_pair_to_february(&units, &mut input, &mut plan, &first);
    let second = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(
        second.translations[0].intercompany_carry,
        first.translations[0].intercompany_carry
    );
    assert!(second.group.run.matched_pairs.is_empty());
    let opening_code = format!("ELIM-IC-OPENING-service-fee-U{}", input.reporting_unit);
    let opening = second
        .group
        .run
        .eliminations
        .iter()
        .find(|entry| entry.code == opening_code)
        .unwrap();
    assert_eq!(
        opening
            .legs
            .iter()
            .map(|leg| (leg.entity_id, leg.account_id, leg.debits, leg.credits))
            .collect::<Vec<_>>(),
        vec![(id(1), 4000, 720, 0), (id(2), 3100, 0, 720)]
    );
    assert!(opening.is_balanced());
    assert!(
        second
            .group
            .run
            .income_eliminations
            .iter()
            .all(|entry| !entry.code.contains("service-fee"))
    );
    assert_eq!(value(&second.group.run.income_statement, "net_income"), 0);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 21120);
    assert_eq!(value(&second.group.run.balance_sheet, "liabilities"), 1600);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        19520
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1760
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);

    // No February income uses the February average. The evidence still binds
    // that selected rate, while January's pair retains its USD720 carrying value.
    let mut different_average = plan.clone();
    different_average.average_rate = rate(&units, 9, 10, date(2, 28), FxRatePurpose::PeriodAverage);
    let alternative = run(&units, &input, &[different_average]).unwrap();
    assert_eq!(alternative.group.run, second.group.run);
    assert_ne!(alternative.digest().unwrap(), second.digest().unwrap());

    let mut tampered = second.clone();
    tampered.translations[0].intercompany_carry[0].reporting_net += 1;
    assert_ne!(tampered.digest().unwrap(), second.digest().unwrap());
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            &[plan],
            &units,
            TranslatedConsolidationOptions::default(),
            &tampered
        )
        .is_err()
    );
}

#[test]
fn carried_income_pair_identity_completeness_amount_and_closing_tampering_refuse() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    carry_income_pair_to_february(&units, &mut input, &mut plan, &first);
    run(&units, &input, std::slice::from_ref(&plan)).unwrap();

    for plant in 0..9 {
        let mut wrong = plan.clone();
        match plant {
            0 => wrong.intercompany_opening.clear(),
            1 => wrong
                .intercompany_opening
                .push(wrong.intercompany_opening[0].clone()),
            2 => wrong.intercompany_opening[0].pair_key = "another-fee".into(),
            3 => wrong.intercompany_opening[0].account_id = 5,
            4 => wrong.intercompany_opening[0].counterparty_entity = id(99),
            5 => wrong.intercompany_opening[0].functional_net += 1,
            6 => wrong.intercompany_opening[0].reporting_net += 1,
            7 => wrong.intercompany_opening[0].reporting_net = i128::MIN,
            8 => wrong.income_close_state = IncomeCloseState::Closed,
            _ => unreachable!(),
        }
        assert!(
            run(&units, &input, &[wrong]).is_err(),
            "accepted carry mutation {plant}"
        );
    }
}

#[test]
fn closed_first_period_income_pairs_do_not_create_an_at_par_opening() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let usd = input.reporting_unit;
    let cad = input.members[1].functional_unit;
    input.members[0].accounts.push(account(4, "Retained", 3));
    input.members[0].mapping.entries.push(AccountMapping {
        source_account_id: 4,
        group_account_id: 3100,
    });
    input.members[0].stock.push(row(4, usd, 0, 720));
    input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 8)
        .unwrap()
        .debits = 720;
    input.members[1].stock.push(row(4, cad, 0, 1000));
    input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 5)
        .unwrap()
        .debits = 3000;
    input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .credits = 2000;
    for member in &mut input.members {
        member.intercompany[0].stock_net = 0;
    }
    plan.income_close_state = IncomeCloseState::Closed;
    let output = run(&units, &input, &[plan]).unwrap();
    assert!(output.group.run.matched_pairs.is_empty());
    assert!(
        output
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| !entry.code.starts_with("ELIM-IC-OPENING-"))
    );
    assert!(
        output
            .group
            .run
            .income_eliminations
            .iter()
            .any(|entry| entry.code.contains("service-fee"))
    );
    assert_eq!(
        value(&output.group.run.income_statement, "net_income"),
        1296
    );
    assert_eq!(
        value(&output.group.run.balance_sheet, "total_equity"),
        18970
    );
    assert_eq!(value(&output.group.run.balance_sheet, "balance_check"), 0);
}

#[test]
fn capital_reversal_uses_its_original_rate_and_its_own_period_for_cta() {
    let (units, mut input, mut plan) = fixture();
    let first = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    carry_income_pair_to_february(&units, &mut input, &mut plan, &first);
    let usd = input.reporting_unit;
    let cad = input.members[1].functional_unit;
    // Reverse the full CAD10,000 capital issuance in February. The parent
    // also recovers its USD5,600 investment; the ownership law still applies.
    input.members[0].stock[0].debits = 15600;
    *input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 2)
        .unwrap() = row(2, usd, 5600, 5600);
    input.members[1].stock[0].credits = 10000;
    *input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 3)
        .unwrap() = row(3, cad, 10000, 10000);
    plan.equity_layers.push(EquityTranslationLayer {
        account_id: 3,
        historical_date: date(1, 1),
        activity_date: date(2, 16),
        net: 10000,
        dividend: false,
    });
    let second = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let mut reordered = plan.clone();
    reordered.equity_layers.reverse();
    assert_eq!(run(&units, &input, &[reordered]).unwrap(), second);
    let translated = &second.translations[0].statement;
    assert_eq!(translated.total_contributed_equity_reporting, 0);
    assert_eq!(translated.translated_net_income_reporting, 0);
    assert_eq!(translated.ending_retained_earnings_reporting, 1440);
    let cta = &translated.cta_schedule;
    assert_eq!(cta.prior_cumulative_cta_credit, 560);
    assert_eq!(cta.opening_net_assets_retranslation, 600);
    assert_eq!(cta.period_net_income_spread, 0);
    assert_eq!(cta.equity_and_dividend_spread, -1000);
    assert_eq!(cta.delta_cta_credit, -400);
    assert_eq!(cta.ending_cumulative_cta_credit, 160);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 18800);
    assert_eq!(value(&second.group.run.balance_sheet, "liabilities"), 1600);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        17200
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        320
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);

    // Reclassifying this movement into January leaves the ending capital and
    // CTA unchanged, but would assign February's capital spread to opening
    // retranslation. Replay must bind the complete decomposition and date.
    let mut wrong_period = plan.clone();
    wrong_period.equity_layers[1].activity_date = date(1, 1);
    let wrong = run(&units, &input, std::slice::from_ref(&wrong_period)).unwrap();
    assert_eq!(wrong.group.run, second.group.run);
    assert_eq!(
        wrong.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        160
    );
    assert_eq!(
        wrong.translations[0]
            .statement
            .cta_schedule
            .equity_and_dividend_spread,
        0
    );
    assert_ne!(
        wrong.translation_plan_digest,
        second.translation_plan_digest
    );
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            &[wrong_period],
            &units,
            TranslatedConsolidationOptions::default(),
            &second
        )
        .is_err()
    );

    let mut future = plan;
    future.equity_layers[1].activity_date = date(3, 1);
    assert!(run(&units, &input, &[future]).is_err());
}

#[test]
fn distinct_equity_activity_dates_are_bound_even_when_they_share_one_period() {
    let (units, input, mut plan) = fixture();
    let original = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    plan.equity_layers[0].activity_date = date(1, 2);
    let changed = run(&units, &input, &[plan]).unwrap();
    assert_eq!(changed.translations, original.translations);
    assert_eq!(changed.group, original.group);
    assert_ne!(
        changed.translation_plan_digest,
        original.translation_plan_digest
    );
    assert_ne!(changed.digest().unwrap(), original.digest().unwrap());
}

fn close_fixture_income(member: &mut BookMemberInput) -> MemberIncomeClosing {
    if !member.accounts.iter().any(|account| account.id == 4) {
        member.accounts.push(account(4, "Retained", 3));
        member.mapping.entries.push(AccountMapping {
            source_account_id: 4,
            group_account_id: 3100,
        });
    }
    let mut retained_debits = 0;
    let mut retained_credits = 0;
    // Preserve the real per-account Closing legs, including both sides of
    // retained gross activity. Never synthesize nominal reopening turnover.
    for balance in &mut member.stock {
        if !member.accounts.iter().any(|account| {
            account.id == balance.account_id && matches!(account.account_type, 4 | 5)
        }) {
            continue;
        }
        let net = balance.debits - balance.credits;
        if net > 0 {
            balance.credits += net;
            retained_debits += net;
        } else {
            balance.debits -= net;
            retained_credits -= net;
        }
    }
    if let Some(retained) = member
        .stock
        .iter_mut()
        .find(|balance| balance.account_id == 4)
    {
        retained.debits += retained_debits;
        retained.credits += retained_credits;
    } else {
        member.stock.push(row(
            4,
            member.functional_unit,
            retained_debits,
            retained_credits,
        ));
    }
    let mut pairs = Vec::new();
    for pair in &mut member.intercompany {
        assert_eq!(pair.kind, IntercompanyPairKind::ReciprocalRevenueExpense);
        pairs.push(IntercompanyClosingAttribution {
            pair_key: pair.pair_key.clone(),
            source_account_id: pair.account_id,
            counterparty_entity: pair.counterparty_entity,
            retained_account_id: 4,
            closed_net: pair.stock_net,
            current_closed_net: pair.income_net,
        });
        pair.stock_net = 0;
    }
    MemberIncomeClosing {
        entity_id: member.entity_id,
        source_digest: member.snapshot.source_digest,
        current_income_was_closed: true,
        pairs,
    }
}

fn run_with_closings(
    units: &UnitRegistry,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    closings: &[MemberIncomeClosing],
) -> Result<TranslatedMultiBookRun, fa_concordat::ConcordatError> {
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    consolidate_multi_book_translated(
        &mut budget,
        input,
        plans,
        units,
        TranslatedConsolidationOptions {
            adjustments: None,
            closings,
        },
    )
    .map(|computed| computed.run)
}

fn run_with_closings_and_adjustments(
    units: &UnitRegistry,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    closings: &[MemberIncomeClosing],
    adjustments: &GroupAdjustments,
) -> Result<TranslatedMultiBookRun, fa_concordat::ConcordatError> {
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    consolidate_multi_book_translated(
        &mut budget,
        input,
        plans,
        units,
        TranslatedConsolidationOptions {
            adjustments: Some(adjustments),
            closings,
        },
    )
    .map(|computed| computed.run)
}

fn closing_pair_stock_legs(output: &MultiBookConsolidationRun) -> Vec<(Id128, u128, i128, i128)> {
    let mut legs = output
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("service-fee"))
        .flat_map(|entry| entry.legs.iter())
        .map(|leg| (leg.entity_id, leg.account_id, leg.debits, leg.credits))
        .collect::<Vec<_>>();
    legs.sort();
    legs
}

#[test]
fn explicit_closing_attribution_eliminates_each_endpoint_from_its_physical_stock() {
    let (units, input, plan) = income_pair_fixture();
    let baseline = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    let empty = run_with_closings(&units, &input, std::slice::from_ref(&plan), &[]).unwrap();
    assert_eq!(
        empty, baseline,
        "empty Closing inputs preserve legacy bytes"
    );

    for (parent_closed, foreign_closed) in [(true, true), (true, false), (false, true)] {
        let mut selected = input.clone();
        let mut selected_plan = plan.clone();
        let mut closings = Vec::new();
        if parent_closed {
            closings.push(close_fixture_income(&mut selected.members[0]));
        }
        if foreign_closed {
            closings.push(close_fixture_income(&mut selected.members[1]));
            selected_plan.income_close_state = IncomeCloseState::Closed;
        }
        let source = selected.clone();
        let output = run_with_closings(
            &units,
            &selected,
            std::slice::from_ref(&selected_plan),
            &closings,
        )
        .unwrap();
        assert_eq!(selected, source, "Closing cannot alter the supplied source");
        assert_eq!(
            closing_pair_stock_legs(&output.group),
            vec![
                (id(1), if parent_closed { 3100 } else { 4000 }, 720, 0),
                (id(2), if foreign_closed { 3100 } else { 5000 }, 0, 720),
            ],
            "wrong physical stock destination for {parent_closed}/{foreign_closed}"
        );
        assert_eq!(
            output.group.run.income_statement,
            baseline.group.run.income_statement
        );
        assert_eq!(
            value(&output.group.run.income_statement, "net_income"),
            1296
        );
        assert_eq!(value(&output.group.run.balance_sheet, "assets"), 20470);
        assert_eq!(value(&output.group.run.balance_sheet, "liabilities"), 1500);
        assert_eq!(
            value(&output.group.run.balance_sheet, "total_equity"),
            18970
        );
        assert_eq!(value(&output.group.run.balance_sheet, "balance_check"), 0);
        assert_eq!(
            value(&output.group.run.balance_sheet, "unclosed_earnings"),
            if foreign_closed { 0 } else { 1296 }
        );
        assert_eq!(
            value(&output.group.run.balance_sheet, "equity"),
            if foreign_closed { 18970 } else { 17674 }
        );
        assert_eq!(
            output.group.run.equity_reconciliations[0].non_controlling_interest_equity,
            1650
        );
        assert_eq!(
            output.translations[0]
                .statement
                .translated_net_income_reporting,
            720
        );
        assert_eq!(
            output.translations[0]
                .statement
                .cta_schedule
                .ending_cumulative_cta_credit,
            530
        );
        assert!(
            output
                .group
                .run
                .eliminations
                .iter()
                .all(|entry| entry.is_balanced())
        );
        assert!(
            output
                .group
                .run
                .income_eliminations
                .iter()
                .all(|entry| entry.is_balanced())
        );
        assert_eq!(
            output.translations[0].intercompany_carry,
            vec![IntercompanyTranslationCarry {
                pair_key: "service-fee".into(),
                account_id: 6,
                counterparty_entity: id(1),
                functional_net: 1000,
                reporting_net: 720,
            }]
        );
        closings.reverse();
        let reordered = run_with_closings(&units, &selected, &[selected_plan], &closings).unwrap();
        assert_eq!(
            reordered, output,
            "Closing source order is not accounting evidence"
        );
    }
}

#[test]
fn closed_income_pair_carries_at_its_original_reporting_value_then_reverses() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let mut closings = vec![
        close_fixture_income(&mut input.members[0]),
        close_fixture_income(&mut input.members[1]),
    ];
    plan.income_close_state = IncomeCloseState::Closed;
    let first = run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();
    carry_income_pair_to_february(&units, &mut input, &mut plan, &first);
    plan.income_close_state = IncomeCloseState::Unclosed;
    for closing in &mut closings {
        closing.current_income_was_closed = false;
        for pair in &mut closing.pairs {
            pair.current_closed_net = 0;
        }
    }
    let carried =
        run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();
    assert_eq!(
        carried.translations[0].intercompany_carry,
        first.translations[0].intercompany_carry
    );
    assert_eq!(
        closing_pair_stock_legs(&carried.group),
        vec![(id(1), 3100, 720, 0), (id(2), 3100, 0, 720)]
    );
    assert_eq!(value(&carried.group.run.income_statement, "net_income"), 0);
    assert_eq!(
        value(&carried.group.run.balance_sheet, "total_equity"),
        19520
    );
    assert_eq!(
        value(&carried.group.run.balance_sheet, "unclosed_earnings"),
        0
    );
    assert_eq!(
        carried.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1760
    );
    assert_eq!(
        carried.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        1080
    );

    // The source Closing stays in retained earnings. A later economic reversal
    // is ordinary current nominal activity; it does not undo the old Closing.
    let usd = input.reporting_unit;
    let cad = input.members[1].functional_unit;
    input.members[0].stock[0].credits += 720;
    input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 8)
        .unwrap()
        .debits += 720;
    input.members[0].income = vec![row(8, usd, 720, 0)];
    input.members[0].intercompany[0].stock_net = 720;
    input.members[0].intercompany[0].income_net = 720;
    input.members[1].stock[0].debits += 1000;
    input.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .credits += 1000;
    input.members[1].income = vec![row(6, cad, 0, 1000)];
    input.members[1].intercompany[0].stock_net = -1000;
    input.members[1].intercompany[0].income_net = -1000;
    // The opposite current income must match the peer exactly at the selected
    // period rate. The changed closing rate still produces current CTA.
    plan.average_rate = rate(&units, 18, 25, date(2, 28), FxRatePurpose::PeriodAverage);
    let reversed =
        run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();
    assert_eq!(
        closing_pair_stock_legs(&reversed.group),
        vec![
            (id(1), 3100, 720, 0),
            (id(1), 4000, 0, 720),
            (id(2), 3100, 0, 720),
            (id(2), 5000, 720, 0),
        ]
    );
    assert_eq!(
        reversed.translations[0].intercompany_carry,
        vec![IntercompanyTranslationCarry {
            pair_key: "service-fee".into(),
            account_id: 6,
            counterparty_entity: id(1),
            functional_net: 0,
            reporting_net: 0,
        }]
    );
    assert_eq!(
        reversed.translations[0].ending_retained_earnings_functional_credit,
        2000
    );
    assert_eq!(
        reversed.translations[0]
            .statement
            .ending_retained_earnings_reporting,
        1440
    );
    assert_eq!(
        reversed.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        1160
    );
    assert_eq!(value(&reversed.group.run.balance_sheet, "assets"), 21200);
    assert_eq!(
        value(&reversed.group.run.balance_sheet, "liabilities"),
        1600
    );
    assert_eq!(
        value(&reversed.group.run.balance_sheet, "total_equity"),
        19600
    );
    assert_eq!(value(&reversed.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&reversed.group.run.income_statement, "net_income"),
        -144
    );
    assert_eq!(
        reversed.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1920
    );
    let mut missing = plan.clone();
    missing.intercompany_opening.clear();
    assert!(run_with_closings(&units, &input, &[missing], &closings).is_err());
    let mut wrong_average = plan;
    wrong_average.average_rate = rate(&units, 19, 20, date(2, 28), FxRatePurpose::PeriodAverage);
    assert!(run_with_closings(&units, &input, &[wrong_average], &closings).is_err());
}

#[test]
fn explicit_closing_rejects_false_source_gross_and_mismatched_stock_or_income() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let closings = vec![
        close_fixture_income(&mut input.members[0]),
        close_fixture_income(&mut input.members[1]),
    ];
    plan.income_close_state = IncomeCloseState::Closed;
    run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();

    // Collapsing retained gross leaves the same net balance and balanced book,
    // but removes the debit population claimed by the closed expense pair.
    let mut collapsed = input.clone();
    let retained = collapsed.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 4)
        .unwrap();
    retained.debits = 0;
    retained.credits = 1000;
    let error = run_with_closings(&units, &collapsed, std::slice::from_ref(&plan), &closings)
        .unwrap_err()
        .to_string();
    assert!(error.contains("original gross"), "{error}");
    let mut adjustments = group_expense(&collapsed);
    adjustments.members[0].stock = vec![
        row(3100, input.reporting_unit, 720, 0),
        row(1000, input.reporting_unit, 0, 720),
    ];
    adjustments.members[0].income.clear();
    assert!(
        run_with_closings_and_adjustments(
            &units,
            &collapsed,
            std::slice::from_ref(&plan),
            &closings,
            &adjustments
        )
        .is_err(),
        "reporting adjustments cannot supply missing original retained gross"
    );

    let mut stock_mismatch = input.clone();
    stock_mismatch.members[0].stock[0].debits += 1;
    stock_mismatch.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 4)
        .unwrap()
        .credits += 1;
    let mut wrong_closings = closings.clone();
    wrong_closings[0].pairs[0].closed_net -= 1;
    assert!(
        run_with_closings(
            &units,
            &stock_mismatch,
            std::slice::from_ref(&plan),
            &wrong_closings
        )
        .is_err()
    );

    let mut income_mismatch = input.clone();
    income_mismatch.members[1].intercompany[0].income_net += 1;
    let mut wrong_closings = closings.clone();
    wrong_closings[1].pairs[0].closed_net += 1;
    wrong_closings[1].pairs[0].current_closed_net += 1;
    assert!(
        run_with_closings(
            &units,
            &income_mismatch,
            std::slice::from_ref(&plan),
            &wrong_closings
        )
        .is_err()
    );

    for mutation in 0..9 {
        let mut wrong = closings.clone();
        match mutation {
            0 => wrong[1].source_digest = Oid([0; 32]),
            1 => wrong[1].source_digest = Oid([99; 32]),
            2 => wrong[1].entity_id = id(99),
            3 => wrong[1].pairs[0].pair_key = "another-pair".into(),
            4 => wrong[1].pairs[0].source_account_id = 5,
            5 => wrong[1].pairs[0].counterparty_entity = id(99),
            6 => wrong[1].pairs[0].retained_account_id = 3,
            7 => wrong[1].pairs[0].current_closed_net -= 1,
            8 => {
                let repeated = wrong[1].pairs[0].clone();
                wrong[1].pairs.push(repeated);
            }
            _ => unreachable!(),
        }
        assert!(
            run_with_closings(&units, &input, std::slice::from_ref(&plan), &wrong).is_err(),
            "accepted Closing evidence mutation {mutation}"
        );
    }
    assert!(
        run_with_closings(&units, &input, &[plan], &closings[..1]).is_err(),
        "an affected foreign Closed endpoint needs its own Closing allocation"
    );
}

#[test]
fn foreign_unclosed_state_refuses_closed_unrelated_zero_net_current_income() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let mut closings = vec![
        close_fixture_income(&mut input.members[0]),
        close_fixture_income(&mut input.members[1]),
    ];
    plan.income_close_state = IncomeCloseState::Closed;
    let first = run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();
    carry_income_pair_to_february(&units, &mut input, &mut plan, &first);
    plan.income_close_state = IncomeCloseState::Unclosed;
    for closing in &mut closings {
        closing.current_income_was_closed = false;
        closing.pairs[0].current_closed_net = 0;
    }
    let cad = input.members[1].functional_unit;
    let member = &mut input.members[1];
    member.income = vec![row(5, cad, 0, 100), row(6, cad, 100, 0)];
    for account_id in [4, 5, 6] {
        let source = member
            .stock
            .iter_mut()
            .find(|row| row.account_id == account_id)
            .unwrap();
        source.debits += 100;
        source.credits += 100;
    }
    // The old service pair has no current income. Nevertheless a genuine
    // Closing covered the unrelated current sale and cost, whose net is zero.
    closings[1].current_income_was_closed = true;
    assert_eq!(member.intercompany[0].income_net, 0);
    assert_eq!(closings[1].pairs[0].current_closed_net, 0);
    assert!(
        run_with_closings(&units, &input, &[plan], &closings).is_err(),
        "pair-only or net-income-only checks must not hide a member-wide Closing"
    );
}

#[test]
fn closing_attribution_precedes_reporting_adjustments_and_preserves_minority_allocation() {
    let (units, mut input, mut plan) = income_pair_fixture();
    let closings = vec![
        close_fixture_income(&mut input.members[0]),
        close_fixture_income(&mut input.members[1]),
    ];
    plan.income_close_state = IncomeCloseState::Closed;
    let baseline =
        run_with_closings(&units, &input, std::slice::from_ref(&plan), &closings).unwrap();
    // Group account 5000 is the service-fee intercompany elimination endpoint in
    // income_pair_fixture, so a top-side adjustment against 5000 must be refused.
    let reserved_adjustments = group_expense(&input);
    let reserved_err = run_with_closings_and_adjustments(
        &units,
        &input,
        std::slice::from_ref(&plan),
        &closings,
        &reserved_adjustments,
    )
    .unwrap_err()
    .to_string();
    assert!(
        reserved_err.contains("participates in intercompany"),
        "{reserved_err}"
    );
    // Use an unreserved group expense account (5100) for the top-side adjustment.
    input.accounts.push(account(5100, "GroupAdminExpense", 5));
    let mut adjustments = reserved_adjustments;
    adjustments.members[0].stock[1].account_id = 5100;
    adjustments.members[0].income[0].account_id = 5100;
    let adjusted =
        run_with_closings_and_adjustments(&units, &input, &[plan], &closings, &adjustments)
            .unwrap();
    assert_eq!(adjusted.translations, baseline.translations);
    assert_eq!(
        closing_pair_stock_legs(&adjusted.group),
        closing_pair_stock_legs(&baseline.group)
    );
    assert_eq!(value(&adjusted.group.run.balance_sheet, "assets"), 20420);
    assert_eq!(
        value(&adjusted.group.run.balance_sheet, "total_equity"),
        18920
    );
    assert_eq!(value(&adjusted.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&adjusted.group.run.income_statement, "net_income"),
        1256
    );
    assert_eq!(
        adjusted.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        1640
    );
}

/// The parent lent CAD 1,000 at 0.70 and revalued it to 0.75, on a separate
/// valuation account. That it also closed an earlier year changes no figure:
/// the gain is stock of the valuation account, not of the loan's own.
#[test]
fn an_earlier_closed_year_leaves_a_revalued_group_loan_alone() {
    let (units, mut input, plan) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    let parent = &mut input.members[0];
    parent.accounts.push(account(9, "LoanValuation", 1));
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 9,
        group_account_id: 1300,
    });
    parent.stock[0].debits = 9250;
    let loan = [row(7, usd, 700, 0), row(9, usd, 50, 0)];
    parent.stock.extend(loan.clone());
    parent.income.extend(loan);
    parent.intercompany.push(MemberIntercompanyContribution {
        pair_key: "loan".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        account_id: 7,
        counterparty_entity: id(2),
        stock_net: 750,
        income_net: 750,
        valuation: Some(IntercompanyValuationPart {
            account_id: 9,
            stock_net: 50,
            income_net: 50,
        }),
    });
    let subsidiary = &mut input.members[1];
    subsidiary.stock[0].debits = 15000;
    subsidiary.stock.push(row(7, cad, 0, 1000));
    subsidiary.income.push(row(7, cad, 0, 1000));
    subsidiary
        .intercompany
        .push(MemberIntercompanyContribution {
            pair_key: "loan".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            account_id: 7,
            counterparty_entity: id(1),
            stock_net: -1000,
            income_net: -1000,
            valuation: None,
        });

    let never_closed = run(&units, &input, std::slice::from_ref(&plan)).unwrap();
    assert_eq!(
        value(&never_closed.group.run.balance_sheet, "assets"),
        20500
    );
    let earlier_year = MemberIncomeClosing {
        entity_id: id(1),
        source_digest: input.members[0].snapshot.source_digest,
        current_income_was_closed: false,
        pairs: vec![],
    };
    let closed = run_with_closings(&units, &input, &[plan], &[earlier_year]).unwrap();
    assert_eq!(
        closed.group.run.balance_sheet,
        never_closed.group.run.balance_sheet
    );
    assert_eq!(
        closed.group.run.income_statement,
        never_closed.group.run.income_statement
    );
    assert_eq!(
        closed.group.run.eliminations,
        never_closed.group.run.eliminations
    );
}

#[test]
fn at_par_closing_keeps_the_unclosed_peer_on_its_nominal_account() {
    let (_, mut input, _) = income_pair_fixture();
    let usd = input.reporting_unit;
    let parent = &mut input.members[0];
    parent.stock[0].debits = 11000;
    parent
        .stock
        .iter_mut()
        .find(|row| row.account_id == 2)
        .unwrap()
        .debits = 8000;
    parent
        .stock
        .iter_mut()
        .find(|row| row.account_id == 3)
        .unwrap()
        .credits = 18000;
    parent
        .stock
        .iter_mut()
        .find(|row| row.account_id == 8)
        .unwrap()
        .credits = 1000;
    parent.income[0].credits = 1000;
    parent.intercompany[0].stock_net = -1000;
    parent.intercompany[0].income_net = -1000;
    let foreign = &mut input.members[1];
    foreign.functional_unit = usd;
    for source in foreign.stock.iter_mut().chain(foreign.income.iter_mut()) {
        source.unit_id = usd;
    }
    let closing = close_fixture_income(&mut input.members[0]);
    let original = input.clone();
    let output = consolidate_multi_book_with_closing(
        &input,
        ReportingConsolidationOptions {
            closings: &[closing],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(input, original);
    assert_eq!(
        closing_pair_stock_legs(&output),
        vec![(id(1), 3100, 1000, 0), (id(2), 5000, 0, 1000)]
    );
    assert_eq!(value(&output.run.balance_sheet, "assets"), 24000);
    assert_eq!(value(&output.run.balance_sheet, "liabilities"), 2000);
    assert_eq!(value(&output.run.balance_sheet, "total_equity"), 22000);
    assert_eq!(value(&output.run.balance_sheet, "unclosed_earnings"), 1800);
    assert_eq!(value(&output.run.balance_sheet, "balance_check"), 0);
    assert_eq!(value(&output.run.income_statement, "net_income"), 1800);
    assert_eq!(
        output.run.equity_reconciliations[0].non_controlling_interest_equity,
        2200
    );
}

#[test]
fn verify_translated_multi_book_with_closing_and_adjustments_rejects_tamper() {
    let (units, mut input, plan) = fixture();
    let closing = close_fixture_income(&mut input.members[0]);
    let adjustments = group_expense(&input);
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);

    let options = TranslatedConsolidationOptions {
        adjustments: None,
        closings: std::slice::from_ref(&closing),
    };
    let run = consolidate_multi_book_translated(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        options,
    )
    .unwrap()
    .run;
    let audit = verify_translated_multi_book_run(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        options,
        &run,
    )
    .unwrap();
    assert_eq!(audit.run_digest, run.digest().unwrap());

    // Negative control: tampering with a claimed translation CTA figure must fail replay verification.
    let mut tampered = run.clone();
    tampered.translations[0]
        .statement
        .cta_schedule
        .ending_cumulative_cta_credit += 1;
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            std::slice::from_ref(&plan),
            &units,
            options,
            &tampered,
        )
        .is_err()
    );

    let adjusted_options = TranslatedConsolidationOptions {
        adjustments: Some(&adjustments),
        ..options
    };
    let adjusted = consolidate_multi_book_translated(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        adjusted_options,
    )
    .unwrap()
    .run;
    let adjusted_audit = verify_translated_multi_book_run(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        adjusted_options,
        &adjusted,
    )
    .unwrap();
    assert_eq!(adjusted_audit.run_digest, adjusted.digest().unwrap());
    assert_ne!(audit.run_digest, adjusted_audit.run_digest);

    let mut tampered_adjusted = adjusted.clone();
    tampered_adjusted.group.input_digest.0[0] ^= 1;
    assert!(
        verify_translated_multi_book_run(
            &mut budget,
            &input,
            &[plan],
            &units,
            adjusted_options,
            &tampered_adjusted,
        )
        .is_err()
    );
}

#[test]
fn verify_base_currency_multi_book_with_closing_and_adjustments_rejects_tamper() {
    let (units, mut input, _) = fixture();
    let usd = units.lookup("USD").unwrap().0;
    // Match the parent's USD investment balance to 80% of the USD-denominated subsidiary's 10,000 capital.
    input.members[0].stock = vec![
        row(1, usd, 10000, 0),
        row(2, usd, 8000, 0),
        row(3, usd, 0, 18000),
    ];
    let subsidiary = &mut input.members[1];
    subsidiary.functional_unit = usd;
    for source in subsidiary
        .stock
        .iter_mut()
        .chain(subsidiary.income.iter_mut())
    {
        source.unit_id = usd;
    }
    let closing = close_fixture_income(&mut input.members[1]);
    let adjustments = group_expense(&input);

    let options = ReportingConsolidationOptions {
        closings: std::slice::from_ref(&closing),
        ..Default::default()
    };
    let run = consolidate_multi_book_with_closing(&input, options).unwrap();
    verify_multi_book_run_with_closing(&input, options, &run).unwrap();

    // Negative control: tampering with a claimed base-currency closing run digest must fail replay.
    let mut tampered = run.clone();
    tampered.input_digest.0[0] ^= 1;
    assert!(verify_multi_book_run_with_closing(&input, options, &tampered).is_err());

    let adjusted_options = ReportingConsolidationOptions {
        adjustments: Some(&adjustments),
        ..options
    };
    let adjusted = consolidate_multi_book_with_closing(&input, adjusted_options).unwrap();
    verify_multi_book_run_with_closing(&input, adjusted_options, &adjusted).unwrap();
    assert!(verify_multi_book_run_with_closing(&input, options, &adjusted).is_err());

    let mut tampered_adjusted = adjusted.clone();
    tampered_adjusted.input_digest.0[0] ^= 1;
    assert!(
        verify_multi_book_run_with_closing(&input, adjusted_options, &tampered_adjusted).is_err()
    );

    // A full purchase binds the approved allocation as well as Closing and
    // the expense. Swapping evidence alone must fail replay at equal amounts.
    input.ownership[0].ownership_bps = 10_000;
    input.members[0].stock[0] = row(1, usd, 7_500, 0);
    input.members[0].stock[1] = row(2, usd, 10_500, 0);
    input.accounts.push(account(1700, "Goodwill", 1));
    let purchase = AcquisitionAllocation {
        parent_entity: id(1),
        subsidiary_entity: id(2),
        investment_account_id: 1500,
        acquisition_date: date(1, 1),
        consideration: 10_500,
        historical_capital: 10_000,
        ownership_bps: 10_000,
        components: vec![AcquisitionComponent {
            account_id: 1700,
            debit_net: 500,
            goodwill: true,
        }],
        evidence_digest: Oid([91; 32]),
    };
    let acquired = ReportingConsolidationOptions {
        acquisitions: std::slice::from_ref(&purchase),
        ..adjusted_options
    };
    let claim = consolidate_multi_book_with_closing(&input, acquired).unwrap();
    assert_eq!(value(&claim.run.balance_sheet, "assets"), 21_950);
    verify_multi_book_run_with_closing(&input, acquired, &claim).unwrap();
    let other = AcquisitionAllocation {
        evidence_digest: Oid([92; 32]),
        ..purchase
    };
    let substituted = ReportingConsolidationOptions {
        acquisitions: std::slice::from_ref(&other),
        ..adjusted_options
    };
    let same_amounts = consolidate_multi_book_with_closing(&input, substituted).unwrap();
    assert_eq!(claim.run, same_amounts.run);
    assert_ne!(claim.input_digest, same_amounts.input_digest);
    assert!(verify_multi_book_run_with_closing(&input, substituted, &claim).is_err());
}
