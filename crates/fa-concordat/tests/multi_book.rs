//! Economic and refusal fixtures for the shared multi-book consolidation boundary.
//! These supplied folds are test inputs, not evidence of journal admission.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use fa_concordat::elimination_journal::elimination_journal;
use fa_concordat::multi_book::{
    AccountMapping, AcquisitionAllocation, AcquisitionComponent, BookMemberInput, BookSnapshot,
    ChartMapping, GroupAdjustmentMember, GroupAdjustments, IntercompanyStockAttribution,
    IntercompanyValuationPart, MemberIntercompanyContribution, MultiBookConsolidationInput,
    MultiBookConsolidationOptions, MultiBookConsolidationRun, OpeningIntercompanyContribution,
    consolidate_multi_book, verify_multi_book_run,
};
use fa_concordat::{
    ConcordatError, ConsolidationInput, EliminationEntry, EntityMemberInput, IncomeInput,
    IntercompanyPairKind, MatchedIntercompanyPair, OwnershipSpec, consolidate_declared,
};
use fa_model::{Id128, Oid};
use fa_money::rounding::RoundingLaw;
use fa_statements::{Account, AccountBalance, Statement};
use fa_time::DateDay;

const USD: u32 = 1;
const PLAIN: MultiBookConsolidationOptions<'static> = MultiBookConsolidationOptions {
    openings: &[],
    stock_attributions: &[],
    adjustments: None,
    acquisitions: &[],
};

fn adjusted(adjustments: &GroupAdjustments) -> MultiBookConsolidationOptions<'_> {
    MultiBookConsolidationOptions {
        adjustments: Some(adjustments),
        ..PLAIN
    }
}

fn attributed(rows: &[IntercompanyStockAttribution]) -> MultiBookConsolidationOptions<'_> {
    MultiBookConsolidationOptions {
        stock_attributions: rows,
        ..PLAIN
    }
}

#[test]
fn replay_rejects_changed_source_bindings_and_modified_elimination_amounts() {
    let input = fixture();
    let run = consolidate_multi_book(&input, PLAIN).unwrap();
    verify_multi_book_run(&input, PLAIN, &run).unwrap();
    let mut changed = run.clone();
    changed.members[0].snapshot.known_at += 1;
    assert!(verify_multi_book_run(&input, PLAIN, &changed).is_err());
    let mut changed = run.clone();
    changed.run.eliminations[0].legs[0].debits += 1;
    assert!(verify_multi_book_run(&input, PLAIN, &changed).is_err());
    let mut new_input = input;
    new_input.members[0].snapshot.known_at += 1;
    assert!(verify_multi_book_run(&new_input, PLAIN, &run).is_err());
}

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

fn balance(account_id: u128, debits: i128, credits: i128) -> AccountBalance {
    AccountBalance {
        account_id,
        unit_id: USD,
        debits,
        credits,
    }
}

fn chart() -> Vec<Account> {
    vec![
        account(1000, "Cash", 1),
        account(1010, "RestrictedCash", 1),
        account(1300, "IntercompanyReceivable", 1),
        account(1500, "Investment", 1),
        account(2300, "IntercompanyPayable", 2),
        account(3000, "Capital", 3),
        account(3200, "NCI", 3),
        account(4000, "Revenue", 4),
        account(4300, "IntercompanyRevenue", 4),
        account(5000, "Expense", 5),
        account(5300, "IntercompanyExpense", 5),
        account(5900, "NCIIncome", 5),
    ]
}

fn mapping(entries: &[(u128, u128)]) -> ChartMapping {
    ChartMapping {
        version: 1,
        entries: entries
            .iter()
            .map(|&(source_account_id, group_account_id)| AccountMapping {
                source_account_id,
                group_account_id,
            })
            .collect(),
    }
}

fn contribution(
    key: &str,
    kind: IntercompanyPairKind,
    account_id: u128,
    counterparty: u8,
    stock_net: i128,
    income_net: i128,
) -> MemberIntercompanyContribution {
    MemberIntercompanyContribution {
        pair_key: key.into(),
        kind,
        account_id,
        counterparty_entity: id(counterparty),
        stock_net,
        income_net,
        valuation: None,
    }
}

fn ownership() -> OwnershipSpec {
    OwnershipSpec {
        parent_entity: id(1),
        subsidiary_entity: id(2),
        ownership_bps: 8000,
        investment_account_id: 1500,
        subsidiary_equity_account_ids: vec![3000],
        nci_equity_account_id: Some(3200),
        nci_income_account_id: Some(5900),
        rounding_law: RoundingLaw::HalfEven,
        acquisition_allocation: None,
    }
}

fn snapshot(book: u8, prefix: u64, period: &str) -> BookSnapshot {
    BookSnapshot {
        book_id: id(book),
        branch_id: Id128::TRUNK,
        known_at: prefix,
        period: period.into(),
        effective_from: DateDay(100),
        effective_through: DateDay(129),
        source_digest: Oid([book; 32]),
    }
}

fn fixture() -> MultiBookConsolidationInput {
    // Parent: capital 1,000; investment in 80% of Sub's 500 capital = 400.
    // It lends Sub 100 and earns 20 in management fees from Sub.
    // External income is 200 - 50 = 150; standalone profit is 170.
    let parent = BookMemberInput {
        entity_id: id(1),
        snapshot: snapshot(10, 120, "P-2026-11"),
        functional_unit: USD,
        accounts: vec![
            account(1, "BANK", 1),
            account(2, "DUEFROM", 1),
            account(3, "SUBINV", 1),
            account(4, "PAIDIN", 3),
            account(5, "SALES", 4),
            account(6, "FEES", 4),
            account(7, "COST", 5),
        ],
        mapping: mapping(&[
            (1, 1000),
            (2, 1300),
            (3, 1500),
            (4, 3000),
            (5, 4000),
            (6, 4300),
            (7, 5000),
        ]),
        stock: vec![
            balance(1, 670, 0),
            balance(2, 100, 0),
            balance(3, 400, 0),
            balance(4, 0, 1000),
            balance(5, 0, 200),
            balance(6, 0, 20),
            balance(7, 50, 0),
        ],
        income: vec![
            balance(1, 70, 0),
            balance(2, 100, 0),
            balance(5, 0, 200),
            balance(6, 0, 20),
            balance(7, 50, 0),
        ],
        intercompany: vec![
            contribution(
                "loan",
                IntercompanyPairKind::ReciprocalReceivablePayable,
                2,
                2,
                100,
                0,
            ),
            contribution(
                "fee",
                IntercompanyPairKind::ReciprocalRevenueExpense,
                6,
                2,
                -20,
                -20,
            ),
        ],
    };
    // Local account 2 is a liability here and an asset in Parent's chart.
    // Local IDs are scoped by their book; neither account may overwrite the other.
    // Standalone profit = 150 external revenue - 40 costs - 20 management fee = 90.
    let subsidiary = BookMemberInput {
        entity_id: id(2),
        snapshot: snapshot(11, 87, "LEGACY-M11"),
        functional_unit: USD,
        accounts: vec![
            account(1, "101", 1),
            account(2, "201", 2),
            account(3, "301", 3),
            account(4, "401", 4),
            account(5, "501", 5),
            account(6, "502", 5),
        ],
        mapping: mapping(&[
            (1, 1000),
            (2, 2300),
            (3, 3000),
            (4, 4000),
            (5, 5000),
            (6, 5300),
        ]),
        stock: vec![
            balance(1, 690, 0),
            balance(2, 0, 100),
            balance(3, 0, 500),
            balance(4, 0, 150),
            balance(5, 40, 0),
            balance(6, 20, 0),
        ],
        income: vec![
            balance(1, 190, 0),
            balance(2, 0, 100),
            balance(4, 0, 150),
            balance(5, 40, 0),
            balance(6, 20, 0),
        ],
        intercompany: vec![
            contribution(
                "loan",
                IntercompanyPairKind::ReciprocalReceivablePayable,
                2,
                1,
                -100,
                0,
            ),
            contribution(
                "fee",
                IntercompanyPairKind::ReciprocalRevenueExpense,
                6,
                1,
                20,
                20,
            ),
        ],
    };
    MultiBookConsolidationInput {
        consolidation_book_id: id(20),
        branch_id: Id128::TRUNK,
        known_at: 42,
        period: "GROUP-2026-11".into(),
        effective_from: DateDay(100),
        effective_through: DateDay(129),
        reporting_unit: USD,
        accounts: chart(),
        members: vec![parent, subsidiary],
        ownership: vec![ownership()],
    }
}

fn line(statement: &Statement, code: &str) -> i128 {
    statement
        .lines
        .iter()
        .find(|line| line.code == code && line.unit_id == USD)
        .unwrap()
        .amounts[0]
}

fn single_book_member(entity: u8, balances: Vec<AccountBalance>) -> EntityMemberInput {
    EntityMemberInput {
        entity_id: id(entity),
        book_id: id(20),
        known_at: 42,
        balances,
    }
}

fn single_book_fixture() -> ConsolidationInput {
    // Explicit group-chart encodings of the same transactions. Do not derive
    // these through the multi-book mapping implementation being tested.
    ConsolidationInput {
        consolidation_book_id: id(20),
        branch_id: Id128::TRUNK,
        known_at: 42,
        period: "GROUP-2026-11".into(),
        effective_through: DateDay(129),
        accounts: chart(),
        units: vec![USD],
        members: vec![
            single_book_member(
                1,
                vec![
                    balance(1000, 670, 0),
                    balance(1300, 100, 0),
                    balance(1500, 400, 0),
                    balance(3000, 0, 1000),
                    balance(4000, 0, 200),
                    balance(4300, 0, 20),
                    balance(5000, 50, 0),
                ],
            ),
            single_book_member(
                2,
                vec![
                    balance(1000, 690, 0),
                    balance(2300, 0, 100),
                    balance(3000, 0, 500),
                    balance(4000, 0, 150),
                    balance(5000, 40, 0),
                    balance(5300, 20, 0),
                ],
            ),
        ],
        intercompany_pairs: vec![],
        intercompany_accounts: vec![],
        ownership: vec![ownership()],
        income: IncomeInput {
            periods: vec!["GROUP-2026-11".into()],
            effective_from: DateDay(100),
            members: vec![
                single_book_member(
                    1,
                    vec![
                        balance(1000, 70, 0),
                        balance(1300, 100, 0),
                        balance(4000, 0, 200),
                        balance(4300, 0, 20),
                        balance(5000, 50, 0),
                    ],
                ),
                single_book_member(
                    2,
                    vec![
                        balance(1000, 190, 0),
                        balance(2300, 0, 100),
                        balance(4000, 0, 150),
                        balance(5000, 40, 0),
                        balance(5300, 20, 0),
                    ],
                ),
            ],
        },
    }
}

fn matched(
    key: &str,
    kind: IntercompanyPairKind,
    a: u128,
    b: u128,
    net: i128,
) -> MatchedIntercompanyPair {
    MatchedIntercompanyPair {
        pair_code: key.into(),
        kind,
        unit_id: USD,
        entity_a: id(1),
        account_a: a,
        entity_a_net: net,
        entity_b: id(2),
        account_b: b,
        entity_b_net: net.checked_neg().unwrap(),
        difference_leg: None,
    }
}

#[test]
fn split_books_equal_single_book_statements_eliminations_and_eighty_percent_nci() {
    let run = consolidate_multi_book(&fixture(), PLAIN).unwrap();
    let loan = matched(
        "loan",
        IntercompanyPairKind::ReciprocalReceivablePayable,
        1300,
        2300,
        100,
    );
    let fee = matched(
        "fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        4300,
        5300,
        -20,
    );
    let single =
        consolidate_declared(&single_book_fixture(), &[loan, fee.clone()], &[fee]).unwrap();
    assert_eq!(run.run, single);
    assert_eq!(line(&run.run.balance_sheet, "assets"), 1360);
    assert_eq!(line(&run.run.balance_sheet, "liabilities"), 0);
    assert_eq!(line(&run.run.balance_sheet, "equity"), 1118);
    assert_eq!(line(&run.run.balance_sheet, "unclosed_earnings"), 242);
    assert_eq!(line(&run.run.balance_sheet, "total_equity"), 1360);
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.run.income_statement, "revenue"), 350);
    assert_eq!(line(&run.run.income_statement, "expense"), 108);
    assert_eq!(line(&run.run.income_statement, "net_income"), 242);
    let equity = &run.run.equity_reconciliations[0];
    assert_eq!(equity.non_controlling_interest_equity, 118);
    assert_eq!(equity.controlling_interest_equity, 1242);
    assert_eq!(equity.consolidated_total_equity, 1360);
    assert_eq!(run.run.eliminations.len(), 4);
    assert_eq!(run.run.income_eliminations.len(), 2);
    assert!(run.run.eliminations.iter().all(|entry| entry.is_balanced()));
    assert_eq!(run.members.len(), 2);
    assert_eq!(run.members[0].snapshot.known_at, 120);
    assert_eq!(run.members[1].snapshot.known_at, 87);
}

fn group_adjustments() -> GroupAdjustments {
    GroupAdjustments {
        snapshot: snapshot(20, 42, "GROUP-2026-11"),
        members: vec![GroupAdjustmentMember {
            entity_id: id(2),
            stock: vec![balance(1000, 0, 50), balance(5000, 50, 0)],
            income: vec![balance(5000, 50, 0)],
        }],
    }
}

#[test]
fn group_adjustments_reach_statements_before_minority_attribution() {
    let input = fixture();
    let adjustments = group_adjustments();
    let run = consolidate_multi_book(&input, adjusted(&adjustments)).unwrap();
    // Subsidiary's additional expense is 50, of which the minority bears 10.
    // Total group assets fall by 50; controlling current income falls by 40.
    assert_eq!(line(&run.run.balance_sheet, "assets"), 1310);
    assert_eq!(line(&run.run.balance_sheet, "total_equity"), 1310);
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.run.income_statement, "revenue"), 350);
    assert_eq!(line(&run.run.income_statement, "expense"), 148);
    assert_eq!(line(&run.run.income_statement, "net_income"), 202);
    assert_eq!(
        run.run.equity_reconciliations[0].non_controlling_interest_equity,
        108
    );
    assert_eq!(
        run.run.equity_reconciliations[0].controlling_interest_equity,
        1202
    );
    assert_eq!(
        run.members,
        consolidate_multi_book(&input, PLAIN).unwrap().members
    );
    assert!(run.run.eliminations.iter().all(|entry| entry.is_balanced()));
    verify_multi_book_run(&input, adjusted(&adjustments), &run).unwrap();
    assert!(verify_multi_book_run(&input, PLAIN, &run).is_err());

    // Equivalent history in a single multi-entity book must yield exactly the
    // same economic result, including investment, fee and NCI eliminations.
    let mut single = single_book_fixture();
    single.members[1].balances[0].credits = 50;
    single.members[1].balances[4].debits = 90;
    single.income.members[1].balances[0].credits = 50;
    single.income.members[1].balances[3].debits = 90;
    let loan = matched(
        "loan",
        IntercompanyPairKind::ReciprocalReceivablePayable,
        1300,
        2300,
        100,
    );
    let fee = matched(
        "fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        4300,
        5300,
        -20,
    );
    assert_eq!(
        run.run,
        consolidate_declared(&single, &[loan, fee.clone()], &[fee]).unwrap()
    );
}

#[test]
fn group_adjustments_keep_prior_stock_separate_from_current_income() {
    let mut adjustments = group_adjustments();
    // 30 of prior-period expense remains in stock alongside 50 this period.
    adjustments.members[0].stock = vec![balance(1000, 0, 80), balance(5000, 80, 0)];
    let run = consolidate_multi_book(&fixture(), adjusted(&adjustments)).unwrap();
    assert_eq!(line(&run.run.balance_sheet, "assets"), 1280);
    assert_eq!(line(&run.run.income_statement, "net_income"), 202);
    assert_eq!(
        run.run.equity_reconciliations[0].non_controlling_interest_equity,
        102
    );
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
}

#[test]
fn group_adjustment_binding_is_canonical_and_preserves_gross_reversal_history() {
    let input = fixture();
    let mut adjustments = group_adjustments();
    adjustments.members.push(GroupAdjustmentMember {
        entity_id: id(1),
        stock: vec![balance(1000, 10, 10), balance(5000, 10, 10)],
        income: vec![balance(5000, 10, 10)],
    });
    let run = consolidate_multi_book(&input, adjusted(&adjustments)).unwrap();
    let mut reordered = adjustments.clone();
    reordered.members.reverse();
    for member in &mut reordered.members {
        member.stock.reverse();
        member.income.reverse();
    }
    assert_eq!(
        run,
        consolidate_multi_book(&input, adjusted(&reordered)).unwrap()
    );
    let mut without_reversal = adjustments.clone();
    without_reversal.members.pop();
    let without_reversal = consolidate_multi_book(&input, adjusted(&without_reversal)).unwrap();
    assert_eq!(run.run, without_reversal.run);
    assert_ne!(run.input_digest, without_reversal.input_digest);
    let mut changed = adjustments.clone();
    changed.snapshot.source_digest = Oid([99; 32]);
    let changed_run = consolidate_multi_book(&input, adjusted(&changed)).unwrap();
    assert_eq!(run.run, changed_run.run);
    assert_ne!(run.digest().unwrap(), changed_run.digest().unwrap());
    assert!(verify_multi_book_run(&input, adjusted(&changed), &run).is_err());
    let mut forged = run;
    forged.run.income_statement.lines[0].amounts[0] += 1;
    assert!(verify_multi_book_run(&input, adjusted(&adjustments), &forged).is_err());
}

#[test]
fn group_adjustments_refuse_incompatible_coordinates_and_populations() {
    let input = fixture();
    let changes: &[fn(&mut GroupAdjustments)] = &[
        |a| a.snapshot.book_id = id(10),
        |a| a.snapshot.branch_id = id(90),
        |a| a.snapshot.known_at += 1,
        |a| a.snapshot.period = "wrong-period".into(),
        |a| a.snapshot.effective_from = DateDay(101),
        |a| a.snapshot.effective_through = DateDay(130),
        |a| a.snapshot.source_digest = Oid([0; 32]),
        |a| a.members[0].entity_id = id(99),
        |a| a.members.push(a.members[0].clone()),
        |a| a.members[0].stock[0].unit_id = 2,
        |a| a.members[0].stock[0].credits = 49,
        |a| a.members[0].stock[0].debits = -1,
        |a| a.members[0].stock[0].account_id = 9999,
        |a| {
            let repeated = a.members[0].stock[0].clone();
            a.members[0].stock.push(repeated);
        },
        |a| a.members[0].income[0].debits = 51,
        |a| a.members[0].income[0].unit_id = 2,
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut adjustments = group_adjustments();
        change(&mut adjustments);
        assert!(
            consolidate_multi_book(&input, adjusted(&adjustments)).is_err(),
            "case {index}"
        );
    }
    let mut adjustments = group_adjustments();
    adjustments.members[0].stock = vec![balance(5000, 50, 0)];
    adjustments.members.push(GroupAdjustmentMember {
        entity_id: id(1),
        stock: vec![balance(1000, 0, 50)],
        income: vec![],
    });
    assert!(
        consolidate_multi_book(&input, adjusted(&adjustments)).is_err(),
        "entity imbalances cannot cancel"
    );
}

#[test]
fn group_adjustments_cannot_reapply_derived_eliminations_or_hide_gross_activity() {
    let input = fixture();
    for account_id in [1300, 2300, 4300, 5300, 1500, 3000, 3200, 5900] {
        let mut adjustments = group_adjustments();
        adjustments.members[0].stock = vec![balance(account_id, 50, 50)];
        adjustments.members[0].income.clear();
        let error = consolidate_multi_book(&input, adjusted(&adjustments)).unwrap_err();
        assert!(
            error.to_string().contains("derived eliminations"),
            "{account_id}: {error}"
        );
    }
    let mut input = input;
    input
        .accounts
        .iter_mut()
        .find(|a| a.id == 5000)
        .unwrap()
        .is_leaf = false;
    assert!(consolidate_multi_book(&input, adjusted(&group_adjustments())).is_err());
}

#[test]
fn local_chart_ids_are_scoped_and_many_to_one_mapping_conserves_amounts() {
    let original = fixture();
    assert_eq!(
        original.members[0].accounts[1].id,
        original.members[1].accounts[1].id
    );
    assert_ne!(
        original.members[0].accounts[1].account_type,
        original.members[1].accounts[1].account_type
    );
    let baseline = consolidate_multi_book(&original, PLAIN).unwrap();
    let mut split_cash = original.clone();
    let parent = &mut split_cash.members[0];
    parent.accounts.push(account(8, "SECOND-BANK", 1));
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 1000,
    });
    parent.stock[0].debits = 620;
    parent.stock.push(balance(8, 50, 0));
    let split = consolidate_multi_book(&split_cash, PLAIN).unwrap();
    assert_eq!(split.run, baseline.run);
    assert_eq!(line(&split.run.balance_sheet, "assets"), 1360);
    assert_ne!(split.digest().unwrap(), baseline.digest().unwrap());
}

#[test]
fn income_accepts_complete_profit_and_loss_projection_without_balance_sheet_counterlegs() {
    let full = fixture();
    let mut projected = full.clone();
    for member in &mut projected.members {
        member.income.retain(|row| {
            member.accounts.iter().any(|account| {
                account.id == row.account_id && matches!(account.account_type, 4 | 5)
            })
        });
    }
    assert_eq!(
        consolidate_multi_book(&projected, PLAIN).unwrap().run,
        consolidate_multi_book(&full, PLAIN).unwrap().run
    );
}

#[test]
fn collection_order_does_not_change_input_or_result_commitments() {
    let input = fixture();
    let mut permuted = input.clone();
    permuted.accounts.reverse();
    permuted.members.reverse();
    permuted.ownership.reverse();
    for member in &mut permuted.members {
        member.accounts.reverse();
        member.mapping.entries.reverse();
        member.stock.reverse();
        member.income.reverse();
        member.intercompany.reverse();
    }
    assert_eq!(
        input.canonical_bytes().unwrap(),
        permuted.canonical_bytes().unwrap()
    );
    assert_eq!(input.digest().unwrap(), permuted.digest().unwrap());
    let original = consolidate_multi_book(&input, PLAIN).unwrap();
    let reordered = consolidate_multi_book(&permuted, PLAIN).unwrap();
    assert_eq!(
        original.canonical_bytes().unwrap(),
        reordered.canonical_bytes().unwrap()
    );
    assert_eq!(original.digest().unwrap(), reordered.digest().unwrap());
}

#[test]
fn every_source_coordinate_and_mapping_version_is_bound_even_when_amounts_do_not_move() {
    let original = fixture();
    let baseline = consolidate_multi_book(&original, PLAIN).unwrap();
    for mutation in 0..8 {
        let mut changed = original.clone();
        match mutation {
            0 => changed.members[1].snapshot.known_at = 88,
            1 => changed.members[1].snapshot.source_digest = Oid([99; 32]),
            2 => changed.members[1].snapshot.branch_id = id(99),
            3 => changed.members[1].snapshot.book_id = id(99),
            4 => changed.members[1].snapshot.period = "OTHER-LEGACY-CODE".into(),
            5 => changed.members[1].mapping.version = 2,
            6 => {
                changed.members[1].mapping.version = 2;
                changed.members[1].mapping.entries[0].group_account_id = 1010;
            }
            _ => changed.members[0].snapshot.book_id = id(99),
        }
        let rerun = consolidate_multi_book(&changed, PLAIN).unwrap();
        assert_eq!(rerun.run, baseline.run, "mutation {mutation}");
        assert_ne!(
            rerun.input_digest, baseline.input_digest,
            "mutation {mutation}"
        );
        assert_ne!(
            rerun.digest().unwrap(),
            baseline.digest().unwrap(),
            "mutation {mutation}"
        );
    }
    // A new version does not mutate the source inputs used to reproduce v1.
    assert_eq!(consolidate_multi_book(&original, PLAIN).unwrap(), baseline);
}

#[test]
fn unmapped_gross_activity_refuses_even_when_the_account_nets_to_zero() {
    let input = fixture();
    for stock in [true, false] {
        let mut changed = input.clone();
        let parent = &mut changed.members[0];
        parent.accounts.push(account(9, "UNMAPPED", 1));
        let rows = if stock {
            &mut parent.stock
        } else {
            &mut parent.income
        };
        rows.push(balance(9, 7, 7));
        assert!(
            consolidate_multi_book(&changed, PLAIN).is_err(),
            "unmapped gross activity in stock={stock}"
        );
        let parent = &mut changed.members[0];
        let rows = if stock {
            &mut parent.stock
        } else {
            &mut parent.income
        };
        *rows.last_mut().unwrap() = balance(9, 0, 0);
        assert_eq!(
            consolidate_multi_book(&changed, PLAIN).unwrap().run,
            consolidate_multi_book(&input, PLAIN).unwrap().run
        );
    }
}

/// Parent's loan of 100 to Sub was made in a foreign currency for 95 and is
/// revalued by 5 (`fa-zx30`): the item stays on DUEFROM at 95, the
/// revaluation sits on DUEFROMVAL with its gain in FXGAIN. Sub owes 100.
fn revalued_loan_fixture() -> MultiBookConsolidationInput {
    let mut input = fixture();
    let parent = &mut input.members[0];
    parent.accounts.push(account(8, "DUEFROMVAL", 1));
    parent.accounts.push(account(9, "FXGAIN", 4));
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 1300,
    });
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 9,
        group_account_id: 4000,
    });
    for (rows, bank) in [(&mut parent.stock, 675), (&mut parent.income, 75)] {
        for row in &mut *rows {
            match row.account_id {
                1 => row.debits = bank,
                2 => row.debits = 95,
                _ => {}
            }
        }
        rows.push(balance(8, 5, 0));
        rows.push(balance(9, 0, 5));
    }
    let loan = &mut parent.intercompany[0];
    assert_eq!(loan.pair_key, "loan");
    loan.income_net = 5;
    loan.valuation = Some(IntercompanyValuationPart {
        account_id: 8,
        stock_net: 5,
        income_net: 5,
    });
    let owed = &mut input.members[1].intercompany[0];
    assert_eq!(owed.pair_key, "loan");
    owed.income_net = -5;
    input
}

#[test]
fn a_revalued_receivable_eliminates_each_part_on_its_own_account() {
    let base = consolidate_multi_book(&fixture(), PLAIN).unwrap();
    let input = revalued_loan_fixture();
    let run = consolidate_multi_book(&input, PLAIN).unwrap();
    verify_multi_book_run(&input, PLAIN, &run).unwrap();
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    // The loan leaves no receivable behind: assets differ only by the 5 of
    // cash the cheaper loan left, and the revaluation gain stays in profit.
    assert_eq!(
        line(&run.run.balance_sheet, "assets"),
        line(&base.run.balance_sheet, "assets") + 5
    );
    assert_eq!(
        line(&run.run.income_statement, "net_income"),
        line(&base.run.income_statement, "net_income") + 5
    );
    assert_ne!(run.input_digest, base.input_digest);
    let loan: Vec<_> = run
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("-loan-"))
        .collect();
    assert!(!loan.is_empty());
    let (debits, credits) = loan
        .iter()
        .flat_map(|entry| &entry.legs)
        .fold((0, 0), |(d, c), leg| (d + leg.debits, c + leg.credits));
    assert_eq!((debits, credits), (100, 100));

    // The valuation account must map where the item maps.
    let mut elsewhere = revalued_loan_fixture();
    for entry in &mut elsewhere.members[0].mapping.entries {
        if entry.source_account_id == 8 {
            entry.group_account_id = 1010;
        }
    }
    let error = consolidate_multi_book(&elsewhere, PLAIN).unwrap_err();
    assert!(
        error.to_string().contains("valuation account `DUEFROMVAL`"),
        "{error}"
    );
    // A part larger than its account's balance is overconsumption.
    let mut larger = revalued_loan_fixture();
    larger.members[0].intercompany[0].stock_net = 106;
    larger.members[0].intercompany[0]
        .valuation
        .as_mut()
        .unwrap()
        .stock_net = 6;
    larger.members[1].intercompany[0].stock_net = -106;
    assert!(consolidate_multi_book(&larger, PLAIN).is_err());
    // Without the part, the same totals no longer fit the item's account.
    let mut lumped = revalued_loan_fixture();
    lumped.members[0].intercompany[0].valuation = None;
    assert!(consolidate_multi_book(&lumped, PLAIN).is_err());
}

fn shared_pair_fixture() -> MultiBookConsolidationInput {
    let mut input = fixture();
    input.ownership.clear();
    input.members[0].stock = vec![balance(1, 0, 250), balance(2, 250, 0)];
    input.members[1].stock = vec![balance(1, 250, 0), balance(2, 0, 250)];
    for (index, member) in input.members.iter_mut().enumerate() {
        member.income = member.stock.clone();
        let (counterparty, amount) = if index == 0 { (2, 100) } else { (1, -100) };
        member.intercompany = vec![
            contribution(
                "first",
                IntercompanyPairKind::ReciprocalReceivablePayable,
                2,
                counterparty,
                amount,
                0,
            ),
            contribution(
                "second",
                IntercompanyPairKind::ReciprocalReceivablePayable,
                2,
                counterparty,
                amount,
                0,
            ),
        ];
    }
    input
}

#[test]
fn multiple_pair_keys_share_an_account_without_erasing_external_residual_activity() {
    let input = shared_pair_fixture();
    let run = consolidate_multi_book(&input, PLAIN).unwrap();
    assert_eq!(run.run.matched_pairs.len(), 2);
    assert_eq!(run.run.eliminations.len(), 2);
    assert!(run.run.income_eliminations.is_empty());
    assert_eq!(line(&run.run.balance_sheet, "assets"), 50);
    assert_eq!(line(&run.run.balance_sheet, "liabilities"), 50);
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        run.run
            .eliminations
            .iter()
            .flat_map(|entry| &entry.legs)
            .filter(|leg| leg.account_id == 1300)
            .map(|leg| leg.credits)
            .sum::<i128>(),
        200
    );

    let mut overconsumed = input;
    for member in &mut overconsumed.members {
        let mut third = member.intercompany[0].clone();
        third.pair_key = "third".into();
        member.intercompany.push(third);
    }
    assert!(
        consolidate_multi_book(&overconsumed, PLAIN).is_err(),
        "three 100-unit pairs cannot consume a 250-unit source population"
    );
}

#[test]
fn many_to_one_mapping_cannot_hide_overconsumption_of_a_local_pair_endpoint() {
    let mut input = shared_pair_fixture();
    let parent = &mut input.members[0];
    parent.accounts.push(account(8, "EXTERNAL-RECEIVABLE", 1));
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 1300,
    });
    parent.stock[1].debits = 150;
    parent.stock.push(balance(8, 100, 0));
    // The group account still has 250, but the two 100-unit declarations
    // consume local account 2, which now contains only 150. Account 8's
    // external activity must not be used to make this declaration admissible.
    assert!(consolidate_multi_book(&input, PLAIN).is_err());
}

#[test]
fn missing_counterpart_and_timing_differences_refuse_without_a_plug() {
    let input = shared_pair_fixture();
    let mut absent = input.clone();
    absent.members[1].intercompany.pop();
    let error = consolidate_multi_book(&absent, PLAIN)
        .unwrap_err()
        .to_string();
    assert!(error.contains("second"), "{error}");

    let mut timing = input.clone();
    timing.members[1].intercompany[0].stock_net = -99;
    let error = consolidate_multi_book(&timing, PLAIN)
        .unwrap_err()
        .to_string();
    assert!(error.contains("first"), "{error}");
    assert!(
        error.contains("100") && error.contains("99"),
        "both contributions must be visible: {error}"
    );

    let mut outside = input;
    outside.members[0].intercompany[0].counterparty_entity = id(99);
    assert!(consolidate_multi_book(&outside, PLAIN).is_err());
}

#[test]
fn later_income_reversal_is_eliminated_even_when_the_cumulative_pair_is_zero() {
    let mut input = fixture();
    input.ownership.clear();
    for member in &mut input.members {
        member.stock = vec![balance(1, 80, 80), balance(6, 80, 80)];
    }
    input.members[0].income = vec![balance(1, 0, 80), balance(6, 80, 0)];
    input.members[1].income = vec![balance(1, 80, 0), balance(6, 0, 80)];
    input.members[0].intercompany = vec![contribution(
        "prior-fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        6,
        2,
        0,
        80,
    )];
    input.members[1].intercompany = vec![contribution(
        "prior-fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        6,
        1,
        0,
        -80,
    )];
    let run = consolidate_multi_book(&input, PLAIN).unwrap();
    assert!(run.run.eliminations.is_empty());
    assert!(elimination_journal(None, &run).unwrap().is_empty());
    assert!(run.run.matched_pairs.is_empty());
    assert_eq!(run.run.income_eliminations.len(), 1);
    let legs = &run.run.income_eliminations[0].legs;
    assert_eq!(
        legs.iter()
            .map(|leg| (leg.account_id, leg.debits, leg.credits))
            .collect::<Vec<_>>(),
        vec![(4300, 0, 80), (5300, 80, 0)]
    );
    assert_eq!(line(&run.run.income_statement, "revenue"), 0);
    assert_eq!(line(&run.run.income_statement, "expense"), 0);
    assert_eq!(line(&run.run.income_statement, "net_income"), 0);
}

#[test]
fn malformed_members_snapshots_charts_mappings_and_populations_refuse() {
    let input = fixture();
    for plant in 0..24 {
        let mut changed = input.clone();
        match plant {
            0 => changed.members.push(changed.members[0].clone()),
            1 => changed.members[1].entity_id = changed.members[0].entity_id,
            2 => changed.members[1].snapshot.book_id = changed.members[0].snapshot.book_id,
            3 => changed.members[0].snapshot.effective_from = DateDay(101),
            4 => changed.members[0].snapshot.effective_through = DateDay(128),
            5 => changed.members[0].functional_unit = 2,
            6 => changed.members[0].stock[0].unit_id = 2,
            7 => changed.members[0].stock[0].debits = -1,
            8 => changed.members[0].stock[0].account_id = 999,
            9 => {
                let duplicate = changed.members[0].stock[0].clone();
                changed.members[0].stock.push(duplicate);
            }
            10 => {
                let duplicate = changed.members[0].mapping.entries[0].clone();
                changed.members[0].mapping.entries.push(duplicate);
            }
            11 => changed.members[0].mapping.entries[0].group_account_id = 999,
            12 => changed.accounts[0].is_leaf = false,
            13 => changed.members[0].mapping.entries[0].group_account_id = 3000,
            14 => changed.members[0].mapping.version = 0,
            15 => changed.members[0].snapshot.known_at = 0,
            16 => changed.members[0].snapshot.source_digest = Oid([0; 32]),
            17 => changed.members[0].entity_id = id(0),
            18 => changed.members[0].snapshot.book_id = id(0),
            19 => changed.members[0].stock[0].debits = 671,
            20 => changed.members[0].income[0].unit_id = 2,
            21 => {
                let duplicate = changed.members[0].accounts[0].clone();
                changed.members[0].accounts.push(duplicate);
            }
            22 => changed.accounts.push(changed.accounts[0].clone()),
            _ => changed.members[0].mapping.entries[0].source_account_id = 999,
        }
        assert!(
            consolidate_multi_book(&changed, PLAIN).is_err(),
            "accepted malformed plant {plant}"
        );
    }
}

#[test]
fn invalid_pair_declarations_refuse_before_any_elimination() {
    let input = shared_pair_fixture();
    for plant in 0..7 {
        let mut changed = input.clone();
        match plant {
            0 => changed.members[0].intercompany[1].pair_key = "first".into(),
            1 => changed.members[0].intercompany[0].counterparty_entity = id(1),
            2 => {
                changed.members[0].intercompany[0].kind =
                    IntercompanyPairKind::ReciprocalRevenueExpense
            }
            3 => changed.members[0].intercompany[0].account_id = 1,
            4 => changed.members[0].intercompany[0].pair_key = " ".into(),
            5 => changed.members[0].intercompany[0].stock_net = i128::MIN,
            _ => changed.members[0].intercompany[0].income_net = 1,
        }
        assert!(
            consolidate_multi_book(&changed, PLAIN).is_err(),
            "accepted invalid pair plant {plant}"
        );
    }
}

#[test]
fn ownership_routes_require_real_distinct_accounts_of_the_registered_kind() {
    let input = fixture();
    for plant in 0..10 {
        let mut changed = input.clone();
        let owner = &mut changed.ownership[0];
        match plant {
            0 => {
                // Neither missing ID carries a balance: a zero lookup must
                // not turn required investment/capital elimination into a no-op.
                owner.investment_account_id = 999;
                owner.subsidiary_equity_account_ids = vec![998];
            }
            1 => owner.investment_account_id = 4000,
            2 => owner.subsidiary_equity_account_ids = vec![1000],
            3 => owner.subsidiary_equity_account_ids.push(3000),
            4 => owner.nci_equity_account_id = Some(5900),
            5 => owner.nci_income_account_id = Some(4000),
            6 => owner.nci_equity_account_id = Some(3000),
            7 => owner.nci_income_account_id = Some(999),
            8 => {
                changed
                    .accounts
                    .iter_mut()
                    .find(|account| account.id == 3200)
                    .unwrap()
                    .is_leaf = false;
            }
            _ => owner.subsidiary_equity_account_ids.clear(),
        }
        assert!(
            consolidate_multi_book(&changed, PLAIN).is_err(),
            "accepted invalid ownership route plant {plant}"
        );
    }
}

#[test]
fn cyclic_duplicate_or_external_ownership_is_refused() {
    let input = fixture();
    for plant in 0..4 {
        let mut changed = input.clone();
        match plant {
            0 => {
                let mut back_edge = ownership();
                back_edge.parent_entity = id(2);
                back_edge.subsidiary_entity = id(1);
                changed.ownership.push(back_edge);
            }
            1 => changed.ownership.push(ownership()),
            2 => changed.ownership[0].subsidiary_entity = id(99),
            _ => changed.ownership[0].parent_entity = id(1),
        }
        if plant == 3 {
            changed.ownership[0].subsidiary_entity = id(1);
        }
        assert!(
            consolidate_multi_book(&changed, PLAIN).is_err(),
            "accepted invalid ownership graph plant {plant}"
        );
    }
}

#[test]
fn exact_mapping_and_consolidated_totals_refuse_overflow() {
    let mut input = fixture();
    input.ownership.clear();
    for member in &mut input.members {
        member.intercompany.clear();
        member.income.clear();
    }
    input.members[0].stock = vec![balance(1, i128::MAX, 0), balance(4, 0, i128::MAX)];
    input.members[1].stock = vec![balance(1, 1, 0), balance(3, 0, 1)];
    assert!(matches!(
        consolidate_multi_book(&input, PLAIN),
        Err(ConcordatError::Overflow(_)) | Err(ConcordatError::Statement(_))
    ));

    let mut input = fixture();
    input.ownership.clear();
    for member in &mut input.members {
        member.intercompany.clear();
        member.stock.clear();
        member.income.clear();
    }
    let parent = &mut input.members[0];
    parent.accounts.push(account(8, "SECOND-BANK", 1));
    parent.mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 1000,
    });
    parent.stock = vec![balance(1, i128::MAX, i128::MAX), balance(8, 1, 1)];
    assert!(matches!(
        consolidate_multi_book(&input, PLAIN),
        Err(ConcordatError::Overflow(_))
    ));
}

fn closed_fee_fixture() -> (
    MultiBookConsolidationInput,
    Vec<IntercompanyStockAttribution>,
) {
    let mut input = fixture();
    input.accounts.push(account(3100, "Retained", 3));
    input.ownership[0].ownership_bps = 5000;
    // Parent owns half of Sub's capital10, paid5, and earned an internal fee1.
    input.members[0].stock = vec![
        balance(1, 16, 0),
        balance(3, 5, 0),
        balance(4, 0, 20),
        balance(6, 0, 1),
    ];
    input.members[0].income = vec![balance(6, 0, 1)];
    input.members[0].intercompany = vec![contribution(
        "fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        6,
        2,
        0,
        -1,
    )];
    let sub = &mut input.members[1];
    sub.accounts.push(account(7, "RETAINED", 3));
    sub.mapping.entries.push(AccountMapping {
        source_account_id: 7,
        group_account_id: 3100,
    });
    // Sub earned external income2. Only its fee expense1 was closed: the
    // original debit and Closing credit remain in gross nominal stock, while
    // the debit carrying value is now in retained earnings.
    sub.stock = vec![
        balance(1, 11, 0),
        balance(3, 0, 10),
        balance(4, 0, 2),
        balance(6, 1, 1),
        balance(7, 1, 0),
    ];
    sub.income = vec![balance(4, 0, 2), balance(6, 1, 0)];
    sub.intercompany = vec![contribution(
        "fee",
        IntercompanyPairKind::ReciprocalRevenueExpense,
        6,
        1,
        0,
        1,
    )];
    let attributions = vec![
        IntercompanyStockAttribution {
            entity_id: id(1),
            pair_key: "fee".into(),
            source_account_id: 6,
            retained_account_id: None,
            counterparty_entity: id(2),
            nominal_net: -1,
            retained_net: 0,
        },
        IntercompanyStockAttribution {
            entity_id: id(2),
            pair_key: "fee".into(),
            source_account_id: 6,
            retained_account_id: Some(7),
            counterparty_entity: id(1),
            nominal_net: 0,
            retained_net: 1,
        },
    ];
    (input, attributions)
}

#[test]
fn attributed_closed_income_preserves_physical_nci_rounding_and_matches_current_income() {
    let (input, attributions) = closed_fee_fixture();
    let original = input.clone();
    let run = consolidate_multi_book(&input, attributed(&attributions)).unwrap();
    assert_eq!(input, original, "attribution changes no member stock rows");
    assert_eq!(line(&run.run.balance_sheet, "assets"), 27);
    assert_eq!(line(&run.run.balance_sheet, "total_equity"), 27);
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.run.income_statement, "net_income"), 1);
    // Controlling shares round first; the minority receives each residual.
    // Capital5 + unclosed income1 + closed loss(-1) gives minority equity5.
    // Reopening the fee combines earnings1, whose minority residual is1,
    // and would incorrectly change minority equity to6.
    assert_eq!(
        run.run.equity_reconciliations[0].non_controlling_interest_equity,
        5
    );
    let stock = run
        .run
        .eliminations
        .iter()
        .find(|entry| entry.code == "ELIM-IC-STOCK-fee-U1")
        .unwrap();
    assert!(stock.is_balanced());
    assert_eq!(stock.legs.len(), 2);
    assert!(
        stock
            .legs
            .iter()
            .any(|leg| leg.entity_id == id(1) && leg.account_id == 4300 && leg.debits == 1)
    );
    assert!(
        stock
            .legs
            .iter()
            .any(|leg| leg.entity_id == id(2) && leg.account_id == 3100 && leg.credits == 1)
    );
    assert!(
        run.run
            .income_eliminations
            .iter()
            .any(|entry| entry.code == "ELIM-IC-DECLARED-fee-U1")
    );

    let mut reopened = input.clone();
    reopened.members[0].intercompany[0].stock_net = -1;
    reopened.members[1].intercompany[0].stock_net = 1;
    reopened.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .credits = 0;
    reopened.members[1]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 7)
        .unwrap()
        .debits = 0;
    let other_economics = consolidate_multi_book(&reopened, PLAIN).unwrap();
    assert_eq!(
        other_economics.run.equity_reconciliations[0].non_controlling_interest_equity,
        6
    );
    assert_eq!(line(&other_economics.run.balance_sheet, "total_equity"), 27);

    let mut mismatched_income = input;
    mismatched_income.members[1].intercompany[0].income_net = 0;
    assert!(matches!(
        consolidate_multi_book(&mismatched_income, attributed(&attributions)),
        Err(ConcordatError::UnmatchedIntercompanyPair { .. })
    ));
}

#[test]
fn attributed_zero_economic_stock_still_eliminates_closed_original_and_later_reversal() {
    let (mut input, mut attributions) = closed_fee_fixture();
    input.members[0].stock = vec![
        balance(1, 15, 0),
        balance(3, 5, 0),
        balance(4, 0, 20),
        balance(6, 1, 1),
    ];
    input.members[1].stock = vec![
        balance(1, 12, 0),
        balance(3, 0, 10),
        balance(4, 0, 2),
        balance(6, 1, 2),
        balance(7, 1, 0),
    ];
    input.members[0].income = vec![balance(6, 1, 0)];
    input.members[1].income = vec![balance(6, 0, 1)];
    input.members[0].intercompany[0].income_net = 1;
    input.members[1].intercompany[0].income_net = -1;
    attributions[0].nominal_net = 0;
    attributions[1].nominal_net = -1;
    let run = consolidate_multi_book(&input, attributed(&attributions)).unwrap();
    let stock = run
        .run
        .eliminations
        .iter()
        .find(|entry| entry.code == "ELIM-IC-STOCK-fee-U1")
        .unwrap();
    assert!(stock.is_balanced());
    assert_eq!(stock.legs.len(), 2);
    assert!(stock.legs.iter().all(|leg| leg.entity_id == id(2)));
    assert!(
        stock
            .legs
            .iter()
            .any(|leg| leg.account_id == 5300 && leg.debits == 1)
    );
    assert!(
        stock
            .legs
            .iter()
            .any(|leg| leg.account_id == 3100 && leg.credits == 1)
    );
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.run.income_statement, "net_income"), -1);
}

#[test]
fn stock_attribution_binds_zero_accounts_and_is_canonical_without_changing_empty_runs() {
    let input = fixture();
    assert_eq!(
        consolidate_multi_book(&input, MultiBookConsolidationOptions::default()).unwrap(),
        consolidate_multi_book(&input, PLAIN).unwrap()
    );
    assert_eq!(
        consolidate_multi_book(&input, adjusted(&group_adjustments())).unwrap(),
        consolidate_multi_book(
            &input,
            MultiBookConsolidationOptions {
                adjustments: Some(&group_adjustments()),
                ..MultiBookConsolidationOptions::default()
            }
        )
        .unwrap()
    );
    let (mut input, attributions) = closed_fee_fixture();
    input.members[0].accounts.push(account(8, "RETAINED", 3));
    input.members[0].mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 3100,
    });
    let run = consolidate_multi_book(&input, attributed(&attributions)).unwrap();
    let mut reordered = attributions.clone();
    reordered.reverse();
    let mut reordered_input = input.clone();
    reordered_input.members.reverse();
    for member in &mut reordered_input.members {
        member.accounts.reverse();
        member.mapping.entries.reverse();
        member.stock.reverse();
        member.income.reverse();
    }
    assert_eq!(
        run,
        consolidate_multi_book(&reordered_input, attributed(&reordered)).unwrap()
    );
    let mut bound_zero = attributions;
    bound_zero[0].retained_account_id = Some(8);
    let changed = consolidate_multi_book(&input, attributed(&bound_zero)).unwrap();
    assert_eq!(changed.run, run.run);
    assert_ne!(changed.input_digest, run.input_digest);
}

#[test]
fn stock_attribution_rejects_changed_identity_categories_and_duplicate_consumption() {
    let (input, attributions) = closed_fee_fixture();
    assert!(consolidate_multi_book(&input, attributed(&attributions[..1])).is_err());
    for plant in 0..9 {
        let mut rows = attributions.clone();
        match plant {
            0 => rows[0].pair_key = "unknown".into(),
            1 => rows[0].source_account_id = 5,
            2 => rows[0].counterparty_entity = id(1),
            3 => rows[1].retained_account_id = None,
            4 => rows[1].retained_account_id = Some(3),
            5 => rows[1].retained_account_id = Some(6),
            6 => rows[0].nominal_net = 0,
            7 => rows.push(rows[0].clone()),
            8 => rows[1].retained_net = i128::MIN,
            _ => unreachable!(),
        }
        assert!(
            consolidate_multi_book(&input, attributed(&rows)).is_err(),
            "plant {plant}"
        );
    }
    let mut ordinary = input.clone();
    ordinary.members[0].intercompany[0].stock_net = -1;
    ordinary.members[1].intercompany[0].stock_net = 1;
    assert!(consolidate_multi_book(&ordinary, attributed(&attributions)).is_err());
    let openings = vec![
        OpeningIntercompanyContribution {
            entity_id: id(1),
            pair_key: "fee".into(),
            source_account_id: 6,
            carrying_account_id: 6,
            counterparty_entity: id(2),
            net: -1,
        },
        OpeningIntercompanyContribution {
            entity_id: id(2),
            pair_key: "fee".into(),
            source_account_id: 6,
            carrying_account_id: 7,
            counterparty_entity: id(1),
            net: 1,
        },
    ];
    assert!(
        consolidate_multi_book(
            &input,
            MultiBookConsolidationOptions {
                openings: &openings,
                ..attributed(&attributions)
            }
        )
        .is_err()
    );
}

#[test]
fn attributed_stock_reserves_original_gross_jointly_with_openings_before_adjustments() {
    let (mut input, attributions) = closed_fee_fixture();
    let mut openings = Vec::new();
    for member in &mut input.members {
        let mut pair = member.intercompany[0].clone();
        pair.pair_key = "prior-fee".into();
        pair.income_net = 0;
        member.intercompany.push(pair);
        openings.push(OpeningIntercompanyContribution {
            entity_id: member.entity_id,
            pair_key: "prior-fee".into(),
            source_account_id: 6,
            carrying_account_id: if member.entity_id == id(1) { 6 } else { 7 },
            counterparty_entity: if member.entity_id == id(1) {
                id(2)
            } else {
                id(1)
            },
            net: if member.entity_id == id(1) { -1 } else { 1 },
        });
    }
    let adjustment = GroupAdjustments {
        snapshot: BookSnapshot {
            book_id: input.consolidation_book_id,
            branch_id: input.branch_id,
            known_at: input.known_at,
            period: input.period.clone(),
            effective_from: input.effective_from,
            effective_through: input.effective_through,
            source_digest: Oid([70; 32]),
        },
        members: vec![GroupAdjustmentMember {
            entity_id: id(2),
            stock: vec![balance(1000, 0, 10), balance(3100, 10, 0)],
            income: vec![],
        }],
    };
    let error = consolidate_multi_book(
        &input,
        MultiBookConsolidationOptions {
            openings: &openings,
            stock_attributions: &attributions,
            ..adjusted(&adjustment)
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains(
            "ordinary, opening and attributed intercompany stock exceed their original member stock"
        ),
        "{error}"
    );

    // Extra retained turnover on another local leaf maps into the same group
    // account. It still cannot cover attribution from the first local leaf.
    let (mut input, mut attributions) = closed_fee_fixture();
    input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 1)
        .unwrap()
        .debits = 17;
    input.members[0]
        .stock
        .iter_mut()
        .find(|row| row.account_id == 6)
        .unwrap()
        .credits = 2;
    let sub = &mut input.members[1];
    sub.accounts.push(account(8, "OTHER-RETAINED", 3));
    sub.mapping.entries.push(AccountMapping {
        source_account_id: 8,
        group_account_id: 3100,
    });
    sub.stock.push(balance(8, 10, 0));
    sub.stock
        .iter_mut()
        .find(|row| row.account_id == 1)
        .unwrap()
        .debits = 1;
    attributions[0].nominal_net = -2;
    attributions[1].retained_net = 2;
    let error = consolidate_multi_book(&input, attributed(&attributions))
        .unwrap_err()
        .to_string();
    assert!(error.contains("original member stock"), "{error}");
}

fn elimination_positions<'a>(
    journals: impl IntoIterator<Item = &'a [EliminationEntry]>,
) -> BTreeMap<(&'a str, Id128, u128, u32), i128> {
    let mut balances = BTreeMap::new();
    for entry in journals.into_iter().flatten() {
        assert!(entry.is_balanced());
        for leg in &entry.legs {
            assert_ne!(leg.debits == 0, leg.credits == 0);
            let key = (
                entry.code.as_str(),
                leg.entity_id,
                leg.account_id,
                leg.unit_id,
            );
            let slot = balances.entry(key).or_insert(0i128);
            *slot = slot
                .checked_add(leg.debits)
                .unwrap()
                .checked_sub(leg.credits)
                .unwrap();
        }
    }
    balances.retain(|_, net| *net != 0);
    balances
}

#[test]
fn elimination_journal_posts_stock_once_and_revises_only_the_change_in_nci() {
    let mut input = fixture();
    let first = consolidate_multi_book(&input, PLAIN).unwrap();
    let opening = elimination_journal(None, &first).unwrap();
    let positions = elimination_positions([opening.as_slice()]);
    assert_eq!(opening.len(), 4);
    assert_eq!(positions.len(), 9);
    assert_eq!(
        positions[&("ELIM-IC-DECLARED-fee-U1", id(1), 4300, USD)],
        20
    );
    assert_eq!(
        positions[&("ELIM-IC-DECLARED-fee-U1", id(2), 5300, USD)],
        -20
    );
    let nci = format!("ELIM-NCI-{}-U1", id(2).to_hex());
    assert_eq!(positions[&(nci.as_str(), id(2), 5900, USD)], 18);
    assert_eq!(positions[&(nci.as_str(), id(2), 3200, USD)], -18);
    assert_eq!(
        positions,
        elimination_positions([first.run.eliminations.as_slice()])
    );
    assert!(
        elimination_journal(Some(&first), &first)
            .unwrap()
            .is_empty()
    );

    // An approved expense of 50 changes the minority allocation by 10.
    input.known_at = 47;
    let mut adjustments = group_adjustments();
    adjustments.snapshot.known_at = 47;
    let revised = consolidate_multi_book(&input, adjusted(&adjustments)).unwrap();
    let delta = elimination_journal(Some(&first), &revised).unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(
        elimination_positions([delta.as_slice()]),
        BTreeMap::from([
            ((nci.as_str(), id(2), 3200, USD), 10),
            ((nci.as_str(), id(2), 5900, USD), -10),
        ])
    );
    assert_eq!(
        elimination_positions([opening.as_slice(), delta.as_slice()]),
        elimination_positions([revised.run.eliminations.as_slice()])
    );
    let mut reordered = first.clone();
    reordered.members.reverse();
    reordered.run.eliminations.reverse();
    for entry in &mut reordered.run.eliminations {
        entry.legs.reverse();
    }
    assert_eq!(elimination_journal(None, &reordered).unwrap(), opening);
    assert_eq!(
        elimination_journal(Some(&reordered), &revised).unwrap(),
        delta
    );
}

#[test]
fn acquisition_clears_the_whole_investment_and_revises_only_the_fair_value_change() {
    let (input, mut allocation) = acquisition_fixture();
    let original = input.clone();
    assert!(matches!(
        consolidate_multi_book(&input, PLAIN),
        Err(ConcordatError::InvestmentEquityMismatch { .. })
    ));
    let first = run_acquisition(&input, &allocation).unwrap();
    assert_eq!(input, original);
    assert_eq!(line(&first.run.balance_sheet, "assets"), 1295);
    assert_eq!(line(&first.run.balance_sheet, "liabilities"), 35);
    assert_eq!(line(&first.run.balance_sheet, "total_equity"), 1260);
    assert_eq!(line(&first.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&first.run.income_statement, "net_income"), 260);
    assert_eq!(first.run.income_eliminations.len(), 1);
    let opening = elimination_journal(None, &first).unwrap();
    let positions = elimination_positions([opening.as_slice()]);
    let capital = format!("ELIM-EQ-{}-U1", id(2).to_hex());
    let premium = format!("ELIM-PPA-{}-U1", id(2).to_hex());
    assert_eq!(positions[&(capital.as_str(), id(1), 1500, USD)], -500);
    assert_eq!(positions[&(capital.as_str(), id(2), 3000, USD)], 500);
    assert_eq!(positions[&(premium.as_str(), id(1), 1500, USD)], -125);
    assert_eq!(positions[&(premium.as_str(), id(2), 1600, USD)], 150);
    assert_eq!(positions[&(premium.as_str(), id(2), 1700, USD)], 10);
    assert_eq!(positions[&(premium.as_str(), id(2), 2400, USD)], -35);

    // Revised appraisal consumes the remaining goodwill. No second purchase,
    // new capital, fee or loan should be posted in the revision.
    allocation.evidence_digest = Oid([28; 32]);
    allocation.components = vec![component(1600, 160, false), component(2400, -35, false)];
    let revised = run_acquisition(&input, &allocation).unwrap();
    let delta = elimination_journal(Some(&first), &revised).unwrap();
    assert_eq!(
        elimination_positions([delta.as_slice()]),
        BTreeMap::from([
            ((premium.as_str(), id(2), 1600, USD), 10),
            ((premium.as_str(), id(2), 1700, USD), -10),
        ])
    );
    assert!(
        elimination_journal(Some(&revised), &revised)
            .unwrap()
            .is_empty()
    );
}

fn component(account_id: u128, debit_net: i128, goodwill: bool) -> AcquisitionComponent {
    AcquisitionComponent {
        account_id,
        debit_net,
        goodwill,
    }
}

fn acquisition_fixture() -> (MultiBookConsolidationInput, AcquisitionAllocation) {
    let mut input = fixture();
    input.ownership[0].ownership_bps = 10_000;
    input.members[0].stock[0] = balance(1, 445, 0);
    input.members[0].stock[2] = balance(3, 625, 0);
    input.accounts.extend([
        account(1600, "Plant", 1),
        account(1700, "Goodwill", 1),
        account(2400, "Obligation", 2),
    ]);
    let allocation = AcquisitionAllocation {
        parent_entity: id(1),
        subsidiary_entity: id(2),
        investment_account_id: 1500,
        ownership_bps: 10_000,
        acquisition_date: DateDay(98),
        consideration: 625,
        historical_capital: 500,
        components: vec![
            component(1600, 150, false),
            component(2400, -35, false),
            component(1700, 10, true),
        ],
        evidence_digest: Oid([27; 32]),
    };
    (input, allocation)
}

fn run_acquisition(
    input: &MultiBookConsolidationInput,
    allocation: &AcquisitionAllocation,
) -> Result<MultiBookConsolidationRun, ConcordatError> {
    consolidate_multi_book(
        input,
        MultiBookConsolidationOptions {
            acquisitions: std::slice::from_ref(allocation),
            ..PLAIN
        },
    )
}

#[test]
fn allocation_binds_evidence_date_and_goodwill_classification_even_without_intercompany() {
    let (mut input, mut allocation) = acquisition_fixture();
    for member in &mut input.members {
        member.intercompany.clear();
    }
    let first = run_acquisition(&input, &allocation).unwrap();
    allocation.components.reverse();
    assert_eq!(run_acquisition(&input, &allocation).unwrap(), first);
    for changed in [
        AcquisitionAllocation {
            evidence_digest: Oid([47; 32]),
            ..allocation.clone()
        },
        AcquisitionAllocation {
            acquisition_date: DateDay(129),
            ..allocation.clone()
        },
        {
            allocation.components[0].goodwill = false;
            allocation
        },
    ] {
        let revised = run_acquisition(&input, &changed).unwrap();
        assert_eq!(first.run, revised.run);
        assert_ne!(first.input_digest, revised.input_digest);
        assert_ne!(first.digest().unwrap(), revised.digest().unwrap());
    }
}

#[test]
fn acquisition_coexists_with_closing_attribution_and_independent_group_adjustments() {
    let (mut input, attribution) = closed_fee_fixture();
    let (_, mut allocation) = acquisition_fixture();
    input.ownership[0].ownership_bps = 10_000;
    input.members[0].stock[0] = balance(1, 9, 0);
    input.members[0].stock[1] = balance(3, 12, 0);
    input.accounts.push(account(1700, "Goodwill", 1));
    allocation.consideration = 12;
    allocation.historical_capital = 10;
    allocation.components = vec![component(1700, 2, true)];
    let mut adjustments = group_adjustments();
    adjustments.members[0].stock = vec![balance(1000, 0, 1), balance(5000, 1, 0)];
    adjustments.members[0].income = vec![balance(5000, 1, 0)];
    let options = MultiBookConsolidationOptions {
        stock_attributions: &attribution,
        acquisitions: std::slice::from_ref(&allocation),
        ..adjusted(&adjustments)
    };
    let run = consolidate_multi_book(&input, options).unwrap();
    let partitions = verify_multi_book_run(&input, options, &run).unwrap();
    assert_eq!(partitions.len(), 1);
    assert_eq!(partitions[0].noncontrolling_bps, 0);
    let substituted = AcquisitionAllocation {
        evidence_digest: Oid([78; 32]),
        ..allocation.clone()
    };
    let changed = MultiBookConsolidationOptions {
        acquisitions: std::slice::from_ref(&substituted),
        ..options
    };
    let recomputed = consolidate_multi_book(&input, changed).unwrap();
    assert_eq!(recomputed.run, run.run);
    assert_ne!(recomputed.input_digest, run.input_digest);
    assert!(verify_multi_book_run(&input, changed, &run).is_err());
    assert_eq!(line(&run.run.balance_sheet, "total_equity"), 21);
    assert_eq!(line(&run.run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.run.income_statement, "net_income"), 1);
    assert!(
        run.run
            .eliminations
            .iter()
            .any(|entry| entry.code == "ELIM-IC-STOCK-fee-U1")
    );
    assert!(
        run.run
            .eliminations
            .iter()
            .any(|entry| entry.code.starts_with("ELIM-PPA-"))
    );
}

#[test]
fn acquisition_refuses_unproved_basis_unallocated_premium_and_wrong_accounts() {
    let (input, allocation) = acquisition_fixture();
    let refuse = |record: AcquisitionAllocation| {
        assert!(run_acquisition(&input, &record).is_err(), "{record:?}");
    };
    refuse(AcquisitionAllocation {
        consideration: 626,
        historical_capital: 501,
        ..allocation.clone()
    });
    refuse(AcquisitionAllocation {
        consideration: 499,
        ..allocation.clone()
    });
    refuse(AcquisitionAllocation {
        ownership_bps: 8000,
        ..allocation.clone()
    });
    refuse(AcquisitionAllocation {
        acquisition_date: DateDay(130),
        ..allocation.clone()
    });
    refuse(AcquisitionAllocation {
        evidence_digest: Oid([0; 32]),
        ..allocation.clone()
    });
    refuse(AcquisitionAllocation {
        parent_entity: id(8),
        ..allocation.clone()
    });
    for account_id in [1300, 1500, 2300, 3000, 3200, 4000, 5000, 7777] {
        refuse(AcquisitionAllocation {
            components: vec![component(account_id, 125, false)],
            ..allocation.clone()
        });
    }
    for components in [
        vec![],
        vec![component(1600, 124, false)],
        vec![component(1600, 126, false)],
        vec![component(1600, 126, false), component(1700, -1, true)],
        vec![component(1600, 120, true), component(1700, 5, true)],
        vec![component(1600, 120, false), component(1600, 5, false)],
        vec![component(2400, 125, true)],
        vec![component(1700, 125, true), component(1600, 0, false)],
        vec![component(1600, i128::MIN, false)],
        vec![component(1600, 125, false); 1025],
    ] {
        refuse(AcquisitionAllocation {
            components,
            ..allocation.clone()
        });
    }
    let mut partial = input.clone();
    partial.ownership[0].ownership_bps = 8000;
    assert!(run_acquisition(&partial, &allocation).is_err());
    let mut pooled = input;
    let mut other = pooled.members[1].clone();
    other.entity_id = id(3);
    other.snapshot.book_id = id(12);
    other.stock.clear();
    other.income.clear();
    other.intercompany.clear();
    pooled.members.push(other);
    pooled.ownership.push(OwnershipSpec {
        subsidiary_entity: id(3),
        ..pooled.ownership[0].clone()
    });
    assert!(run_acquisition(&pooled, &allocation).is_err());
}

#[test]
fn elimination_journal_carries_a_remapped_loan_and_reverses_a_disappearing_fee() {
    let mut input = fixture();
    let first = consolidate_multi_book(&input, PLAIN).unwrap();
    input.period = "GROUP-2026-12".into();
    input.effective_from = DateDay(130);
    input.effective_through = DateDay(160);
    for member in &mut input.members {
        member.snapshot.period = "M12".into();
        member.snapshot.effective_from = input.effective_from;
        member.snapshot.effective_through = input.effective_through;
        member.snapshot.known_at += 2;
        member.intercompany[1].stock_net = 0;
    }
    // Repay 60 of the loan and reverse the prior fee of 20. Remap the
    // remaining receivable, so the old account must lose its entire credit.
    input.accounts.push(account(1310, "OtherReceivable", 1));
    let parent = &mut input.members[0];
    parent.mapping.version = 2;
    parent.mapping.entries[1].group_account_id = 1310;
    parent.stock[0] = balance(1, 730, 20);
    parent.stock[1] = balance(2, 100, 60);
    parent.stock[5] = balance(6, 20, 20);
    parent.income = vec![balance(6, 20, 0)];
    parent.intercompany[0].stock_net = 40;
    parent.intercompany[1].income_net = 20;
    let sub = &mut input.members[1];
    sub.stock[0] = balance(1, 710, 60);
    sub.stock[1] = balance(2, 60, 100);
    sub.stock[5] = balance(6, 20, 20);
    sub.income = vec![balance(6, 0, 20)];
    sub.intercompany[0].stock_net = -40;
    sub.intercompany[1].income_net = -20;
    let next = consolidate_multi_book(&input, PLAIN).unwrap();
    let delta = elimination_journal(Some(&first), &next).unwrap();
    let loan = "ELIM-IC-DECLARED-loan-U1";
    let fee = "ELIM-IC-DECLARED-fee-U1";
    let nci = format!("ELIM-NCI-{}-U1", id(2).to_hex());
    assert_eq!(delta.len(), 3);
    assert_eq!(
        elimination_positions([delta.as_slice()]),
        BTreeMap::from([
            ((loan, id(1), 1300, USD), 100),
            ((loan, id(1), 1310, USD), -40),
            ((loan, id(2), 2300, USD), -60),
            ((fee, id(1), 4300, USD), -20),
            ((fee, id(2), 5300, USD), 20),
            ((nci.as_str(), id(2), 3200, USD), -4),
            ((nci.as_str(), id(2), 5900, USD), 4),
        ])
    );
    assert_eq!(
        elimination_positions([first.run.eliminations.as_slice(), delta.as_slice()]),
        elimination_positions([next.run.eliminations.as_slice()])
    );
}

#[test]
fn elimination_journal_rejects_misaligned_history_and_malformed_stock() {
    let first = consolidate_multi_book(&fixture(), PLAIN).unwrap();
    for plant in 0..9 {
        let mut input = fixture();
        match plant {
            0 => input.known_at -= 1,
            1 => input.consolidation_book_id = id(99),
            2 => input.branch_id = id(99),
            3 => input.members[0].snapshot.known_at -= 1,
            4 => input.members[0].snapshot.branch_id = id(99),
            5 => input.members[0].snapshot.book_id = id(99),
            6 => input.members[0].snapshot.period = "OTHER".into(),
            7 => input.period = "OTHER".into(),
            _ => {
                input.period = "LATE".into();
                input.effective_from = DateDay(131);
                input.effective_through = DateDay(160);
                for member in &mut input.members {
                    member.snapshot.effective_from = input.effective_from;
                    member.snapshot.effective_through = input.effective_through;
                }
            }
        }
        let current = consolidate_multi_book(&input, PLAIN).unwrap();
        assert!(
            elimination_journal(Some(&first), &current).is_err(),
            "coordinate {plant}"
        );
    }
    for plant in 0..10 {
        let mut forged = first.clone();
        let entries = &mut forged.run.eliminations;
        match plant {
            0 => entries.push(entries[0].clone()),
            1 => entries[0].legs[0].debits += 1,
            2 => entries[0].legs[0].entity_id = id(99),
            3 => entries[0].legs[0].account_id = 999,
            4 => entries[0].legs[0].unit_id = 2,
            5 => entries[0].legs.clear(),
            6 => {
                let duplicate = entries[0].legs.clone();
                entries[0].legs.extend(duplicate);
            }
            7 => forged.run.income_statement.known_at += 1,
            8 => forged.members[1].entity_id = forged.members[0].entity_id,
            _ => {
                entries[0].legs[0].debits += 1;
                entries[0].legs[0].credits += 1;
            }
        }
        assert!(elimination_journal(None, &forged).is_err(), "stock {plant}");
        assert!(
            elimination_journal(Some(&forged), &first).is_err(),
            "prior {plant}"
        );
    }
}

#[test]
fn elimination_journal_refuses_a_change_larger_than_one_signed_mantissa() {
    let first = consolidate_multi_book(&fixture(), PLAIN).unwrap();
    let mut next = first.clone();
    let loan = next
        .run
        .eliminations
        .iter_mut()
        .find(|entry| entry.code == "ELIM-IC-DECLARED-loan-U1")
        .unwrap();
    for leg in &mut loan.legs {
        (leg.debits, leg.credits) = if leg.credits > 0 {
            (i128::MAX, 0)
        } else {
            (0, i128::MAX)
        };
    }
    assert!(loan.is_balanced());
    assert!(matches!(
        elimination_journal(Some(&first), &next),
        Err(ConcordatError::Overflow(_))
    ));
}
