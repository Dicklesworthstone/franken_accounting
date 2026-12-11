//! Single-book statement boundary test after extracting multi-book Concordat
//! consolidation to `crates/fa-concordat` (bead fa-r8zg.9, plan §18.1).
//!
//! Full multi-book consolidation fixtures live in `crates/fa-concordat/tests/multi_book.rs`.

#![forbid(unsafe_code)]

use fa_model::Id128;
use fa_statements::{
    Account, AccountBalance, ColumnInput, StatementDefinition, StatementInput, evaluate,
};
use fa_time::DateDay;

#[test]
fn fa_statements_evaluates_single_book_balance_sheet_independently_of_concordat() {
    const USD: u32 = 1;
    let accounts = vec![
        Account {
            id: 1000,
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            is_leaf: true,
        },
        Account {
            id: 3000,
            code: "3000".into(),
            name: "Capital".into(),
            account_type: 3,
            is_leaf: true,
        },
    ];
    let balances = vec![
        AccountBalance {
            account_id: 1000,
            unit_id: USD,
            debits: 10_000,
            credits: 0,
        },
        AccountBalance {
            account_id: 3000,
            unit_id: USD,
            debits: 0,
            credits: 10_000,
        },
    ];
    let input = StatementInput {
        book_id: Id128([0x41; 16]),
        branch_id: Id128::TRUNK,
        known_at: 1,
        accounts,
        units: vec![USD],
        columns: vec![ColumnInput {
            label: "2026-03-31".into(),
            periods: vec!["FY2026-P03".into()],
            effective_from: None,
            effective_through: DateDay(90),
            balances,
        }],
    };
    let def = StatementDefinition::embedded("balance-sheet").expect("embedded balance sheet");
    let stmt = evaluate(&def, &input).expect("single-book balance sheet evaluates");
    assert_eq!(stmt.columns.len(), 1);
}
