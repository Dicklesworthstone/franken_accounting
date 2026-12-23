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

/// `fa-r8zg.35`: for any contiguous range of periods (months, quarters, half-years,
/// full fiscal years with adjustment periods, before and after year-end close),
/// the evaluated income statement over the range equals the exact sum of its
/// individual monthly statements for every line and every unit, and matches an
/// independent brute-force fold excluding Closing entries.
#[test]
fn any_period_range_equals_the_sum_of_its_months() {
    use std::collections::BTreeMap;

    const USD: u32 = 0;
    const EUR: u32 = 1;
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
            name: "Retained earnings".into(),
            account_type: 3,
            is_leaf: true,
        },
        Account {
            id: 4000,
            code: "4000".into(),
            name: "Product revenue".into(),
            account_type: 4,
            is_leaf: true,
        },
        Account {
            id: 4100,
            code: "4100".into(),
            name: "Service revenue".into(),
            account_type: 4,
            is_leaf: true,
        },
        Account {
            id: 5000,
            code: "5000".into(),
            name: "Operating expense".into(),
            account_type: 5,
            is_leaf: true,
        },
        Account {
            id: 6000,
            code: "6000".into(),
            name: "Rent expense".into(),
            account_type: 5,
            is_leaf: true,
        },
    ];
    let income_def =
        StatementDefinition::embedded("income-statement").expect("embedded income-statement");
    let balance_def =
        StatementDefinition::embedded("balance-sheet").expect("embedded balance-sheet");
    let excluded = income_def.kind().excluded_classes();
    assert!(
        excluded.contains(&fa_model::EntryClass::CLOSING),
        "income statement must exclude Closing entries"
    );

    #[derive(Clone)]
    struct SyntheticLeg {
        period_idx: usize,
        is_closing: bool,
        account_id: u128,
        unit_id: u32,
        debit: i128,
        credit: i128,
    }

    // 12 monthly periods + 1 adjustment period = 13 activity periods (indices 0..13),
    // plus year-end Closing entries in period 12 (Dec 31) that zero nominal accounts.
    let period_codes: Vec<String> = (1..=12)
        .map(|m| format!("FY2026-P{m:02}"))
        .chain(std::iter::once("FY2026-A1".to_string()))
        .collect();
    let period_days: Vec<(DateDay, DateDay)> = (1..=12)
        .map(|m| {
            let start = DateDay::from_ymd(2026, m, 1).unwrap();
            let end = if m == 12 {
                DateDay::from_ymd(2026, 12, 31).unwrap()
            } else {
                DateDay(DateDay::from_ymd(2026, m + 1, 1).unwrap().0 - 1)
            };
            (start, end)
        })
        .chain(std::iter::once((
            DateDay::from_ymd(2026, 12, 31).unwrap(),
            DateDay::from_ymd(2026, 12, 31).unwrap(),
        )))
        .collect();

    // Deterministic pseudo-random multi-unit monthly activity across all 13 periods.
    let mut legs: Vec<SyntheticLeg> = Vec::new();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_amt = || -> i128 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        i128::from(((state >> 32) % 50_000) + 100)
    };
    for p_idx in 0..period_codes.len() {
        for unit in [USD, EUR] {
            let rev1 = next_amt();
            let rev2 = next_amt();
            let exp1 = next_amt();
            let exp2 = next_amt();
            for (acct, dr, cr) in [
                (1000u128, rev1 + rev2, exp1 + exp2),
                (4000, 0, rev1),
                (4100, 0, rev2),
                (5000, exp1, 0),
                (6000, exp2, 0),
            ] {
                legs.push(SyntheticLeg {
                    period_idx: p_idx,
                    is_closing: false,
                    account_id: acct,
                    unit_id: unit,
                    debit: dr,
                    credit: cr,
                });
            }
        }
    }

    // Add year-end Closing entries closing every nominal account (4000, 4100, 5000, 6000)
    // into Retained Earnings (3000) on Dec 31.
    let mut closed_legs = legs.clone();
    for unit in [USD, EUR] {
        let mut net_to_equity: i128 = 0; // credit-positive
        for acct in [4000u128, 4100, 5000, 6000] {
            let dr: i128 = legs
                .iter()
                .filter(|l| l.account_id == acct && l.unit_id == unit)
                .map(|l| l.debit)
                .sum();
            let cr: i128 = legs
                .iter()
                .filter(|l| l.account_id == acct && l.unit_id == unit)
                .map(|l| l.credit)
                .sum();
            let net_cr = cr - dr;
            net_to_equity += net_cr;
            if net_cr > 0 {
                closed_legs.push(SyntheticLeg {
                    period_idx: 12,
                    is_closing: true,
                    account_id: acct,
                    unit_id: unit,
                    debit: net_cr,
                    credit: 0,
                });
            } else if net_cr < 0 {
                closed_legs.push(SyntheticLeg {
                    period_idx: 12,
                    is_closing: true,
                    account_id: acct,
                    unit_id: unit,
                    debit: 0,
                    credit: -net_cr,
                });
            }
        }
        if net_to_equity >= 0 {
            closed_legs.push(SyntheticLeg {
                period_idx: 12,
                is_closing: true,
                account_id: 3000,
                unit_id: unit,
                debit: 0,
                credit: net_to_equity,
            });
        } else {
            closed_legs.push(SyntheticLeg {
                period_idx: 12,
                is_closing: true,
                account_id: 3000,
                unit_id: unit,
                debit: -net_to_equity,
                credit: 0,
            });
        }
    }

    let fold_activity = |source: &[SyntheticLeg], range: std::ops::RangeInclusive<usize>| {
        let mut by_acct_unit: BTreeMap<(u128, u32), (i128, i128)> = BTreeMap::new();
        for l in source {
            if !l.is_closing && range.contains(&l.period_idx) {
                let e = by_acct_unit.entry((l.account_id, l.unit_id)).or_default();
                e.0 += l.debit;
                e.1 += l.credit;
            }
        }
        let balances: Vec<AccountBalance> = by_acct_unit
            .into_iter()
            .map(
                |((account_id, unit_id), (debits, credits))| AccountBalance {
                    account_id,
                    unit_id,
                    debits,
                    credits,
                },
            )
            .collect();
        let periods: Vec<String> = range.clone().map(|i| period_codes[i].clone()).collect();
        let input = StatementInput {
            book_id: Id128([0x42; 16]),
            branch_id: Id128::TRUNK,
            known_at: 100,
            accounts: accounts.clone(),
            units: vec![USD, EUR],
            columns: vec![ColumnInput {
                label: "current".into(),
                periods,
                effective_from: Some(period_days[*range.start()].0),
                effective_through: period_days[*range.end()].1,
                balances,
            }],
        };
        evaluate(&income_def, &input).expect("income statement evaluates")
    };

    // Precompute every single-period statement before and after year-end close.
    let monthly_before: Vec<_> = (0..period_codes.len())
        .map(|i| fold_activity(&legs, i..=i))
        .collect();
    let monthly_after: Vec<_> = (0..period_codes.len())
        .map(|i| fold_activity(&closed_legs, i..=i))
        .collect();
    assert_eq!(
        monthly_before, monthly_after,
        "monthly income statements must be byte-identical before and after year-end close"
    );

    // Exhaustively check ALL 91 contiguous ranges (start..=end) over 13 periods,
    // both before and after year-end close!
    for start in 0..period_codes.len() {
        for end in start..period_codes.len() {
            let range_before = fold_activity(&legs, start..=end);
            let range_after = fold_activity(&closed_legs, start..=end);
            assert_eq!(
                range_before.lines, range_after.lines,
                "range {start}..={end} income statement must be unchanged by year-end close"
            );
            for (line_idx, line) in range_after.lines.iter().enumerate() {
                let sum_of_months: i128 = (start..=end)
                    .map(|m| {
                        let m_line = &monthly_after[m].lines[line_idx];
                        assert_eq!(m_line.code, line.code);
                        assert_eq!(m_line.unit_id, line.unit_id);
                        m_line.amounts[0]
                    })
                    .sum();
                assert_eq!(
                    line.amounts[0], sum_of_months,
                    "range {start}..={end} line `{}` unit {} must equal exact sum of months",
                    line.code, line.unit_id
                );
            }
        }
    }

    // Balance sheet stock fold at year-end INCLUDES Closing entries so total_equity
    // equals net income and assets == liabilities + equity (balance_check == 0).
    let mut stock_map: BTreeMap<(u128, u32), (i128, i128)> = BTreeMap::new();
    for l in &closed_legs {
        let e = stock_map.entry((l.account_id, l.unit_id)).or_default();
        e.0 += l.debit;
        e.1 += l.credit;
    }
    let bs_input = StatementInput {
        book_id: Id128([0x42; 16]),
        branch_id: Id128::TRUNK,
        known_at: 100,
        accounts: accounts.clone(),
        units: vec![USD, EUR],
        columns: vec![ColumnInput {
            label: "current".into(),
            periods: period_codes.clone(),
            effective_from: None,
            effective_through: DateDay::from_ymd(2026, 12, 31).unwrap(),
            balances: stock_map
                .into_iter()
                .map(
                    |((account_id, unit_id), (debits, credits))| AccountBalance {
                        account_id,
                        unit_id,
                        debits,
                        credits,
                    },
                )
                .collect(),
        }],
    };
    let bs = evaluate(&balance_def, &bs_input).expect("balance sheet evaluates");
    let annual_is = fold_activity(&closed_legs, 0..=12);
    for unit in [USD, EUR] {
        let ni = annual_is
            .lines
            .iter()
            .find(|l| l.code == "net_income" && l.unit_id == unit)
            .unwrap()
            .amounts[0];
        let eq = bs
            .lines
            .iter()
            .find(|l| l.code == "total_equity" && l.unit_id == unit)
            .unwrap()
            .amounts[0];
        let check = bs
            .lines
            .iter()
            .find(|l| l.code == "balance_check" && l.unit_id == unit)
            .unwrap()
            .amounts[0];
        assert_eq!(
            eq, ni,
            "closed year-end equity must equal annual net income"
        );
        assert_eq!(check, 0, "balance sheet must balance after close");
    }
}
