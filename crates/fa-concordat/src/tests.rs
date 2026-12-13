use fa_model::limits::MAX_CONSOLIDATION_NCI_ATTRIBUTION_CELLS as MAX_NCI_ATTRIBUTION_CELLS;
use fa_model::{Id128, Oid};
use fa_money::rounding::RoundingLaw;
use fa_statements::{Account, AccountBalance, Statement};
use fa_time::DateDay;

use crate::consolidation::totals_with;
use crate::intercompany::push_reversing_leg;
use crate::nci::{attribute_nci, ownership_attribution_order};
use crate::{
    AcquisitionAllocationComponent, AcquisitionAllocationSpec, AdjustmentLayerLeg, BookKind,
    BookToBookBridge, BookToBookBridgeRow, BookToBookInput, BookToBookReasonCode,
    BridgeExplanation, ConcordatError, ConsolidationInput, EliminationEntry, EntityMemberInput,
    IncomeInput, IntercompanyPairKind, IntercompanyPairSpec, MatchedIntercompanyPair,
    OpeningIntercompanyPair, OwnershipSpec, StockIntercompanyEndpoint, StockIntercompanyPair,
    consolidate, consolidate_declared, consolidate_declared_with_openings,
    consolidate_declared_with_stock_attribution, match_intercompany_pairs, nets_of,
    reconcile_book_to_book, round_bps_share,
};

fn account(id: u128, code: &str, name: &str, account_type: u8) -> Account {
    Account {
        id,
        code: code.into(),
        name: name.into(),
        account_type,
        is_leaf: true,
    }
}

fn bal(account_id: u128, unit_id: u32, debits: i128, credits: i128) -> AccountBalance {
    AccountBalance {
        account_id,
        unit_id,
        debits,
        credits,
    }
}

fn consolidation_chart() -> Vec<Account> {
    vec![
        account(1000, "1000", "Cash", 1),
        account(1300, "1300", "Intercompany Due From Sub", 1),
        account(1500, "1500", "Investment in Subsidiary", 1),
        account(2000, "2000", "Accounts Payable", 2),
        account(2300, "2300", "Intercompany Due To Parent", 2),
        account(3000, "3000", "Common Stock", 3),
        account(3100, "3100", "Subsidiary Common Stock", 3),
        account(3200, "3200", "Non-Controlling Interest", 3),
        account(4000, "4000", "External Revenue", 4),
        account(4300, "4300", "Intercompany Revenue", 4),
        account(5000, "5000", "Operating Expense", 5),
        account(5300, "5300", "Intercompany Expense", 5),
        account(5400, "5400", "Intercompany FX Difference", 5),
        account(5900, "5900", "Net Income Attributable to NCI", 5),
    ]
}

fn disjoint_intercompany_pairs_input() -> ConsolidationInput {
    let member = |id, balances| EntityMemberInput {
        entity_id: Id128([id; 16]),
        book_id: Id128([0x10; 16]),
        known_at: 42,
        balances,
    };
    let members = vec![
        member(1, vec![bal(1300, 1, 100, 0), bal(1000, 1, 0, 100)]),
        member(2, vec![bal(1000, 1, 100, 0), bal(2300, 1, 0, 100)]),
        member(3, vec![bal(1000, 1, 100, 0), bal(2300, 1, 0, 100)]),
        member(4, vec![bal(1300, 1, 100, 0), bal(1000, 1, 0, 100)]),
    ];
    let pair = |code: &str, a, b| IntercompanyPairSpec {
        pair_code: code.into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        entity_a: Id128([a; 16]),
        account_a: 1300,
        entity_b: Id128([b; 16]),
        account_b: 2300,
        difference_account: None,
        max_fx_residual: 0,
    };
    ConsolidationInput {
        consolidation_book_id: Id128([0x20; 16]),
        branch_id: Id128::TRUNK,
        known_at: 42,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: consolidation_chart(),
        units: vec![1],
        members: members.clone(),
        intercompany_pairs: vec![pair("pair-a", 1, 2), pair("pair-b", 4, 3)],
        intercompany_accounts: vec![],
        ownership: vec![],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members,
        },
    }
}

fn declared_pair(code: &str, a: u8, b: u8, amount: i128) -> MatchedIntercompanyPair {
    MatchedIntercompanyPair {
        pair_code: code.into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        unit_id: 1,
        entity_a: Id128([a; 16]),
        account_a: 1300,
        entity_a_net: amount,
        entity_b: Id128([b; 16]),
        account_b: 2300,
        entity_b_net: amount.checked_neg().unwrap(),
        difference_leg: None,
    }
}

#[test]
fn prior_income_pair_openings_are_excluded_from_group_role_residuals() {
    let mut input = disjoint_intercompany_pairs_input();
    input.members.truncate(2);
    input.members[0].balances = vec![bal(1000, 1, 100, 0), bal(4300, 1, 0, 100)];
    input.members[1].balances = vec![bal(1000, 1, 0, 100), bal(5300, 1, 100, 0)];
    input.income.members = input.members.clone();
    for member in &mut input.income.members {
        member.balances.clear();
    }
    input.intercompany_pairs.clear();
    input.intercompany_accounts = vec![4300, 5300];
    let pair = MatchedIntercompanyPair {
        pair_code: "prior-fee".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        unit_id: 1,
        entity_a: Id128([1; 16]),
        account_a: 4300,
        entity_a_net: 0,
        entity_b: Id128([2; 16]),
        account_b: 5300,
        entity_b_net: 0,
        difference_leg: None,
    };
    let opening = OpeningIntercompanyPair {
        pair_code: pair.pair_code.clone(),
        unit_id: pair.unit_id,
        entity_a: pair.entity_a,
        source_account_a: pair.account_a,
        account_a: pair.account_a,
        entity_a_net: -100,
        entity_b: pair.entity_b,
        source_account_b: pair.account_b,
        account_b: pair.account_b,
        entity_b_net: 100,
    };
    let run = consolidate_declared_with_openings(&input, &[pair], &[], &[opening]).unwrap();
    assert!(run.matched_pairs.is_empty());
    assert_eq!(run.eliminations.len(), 1);
    assert_eq!(run.eliminations[0].code, "ELIM-IC-OPENING-prior-fee-U1");
    assert!(run.eliminations[0].is_balanced());
    assert!(run.income_eliminations.is_empty());
    assert_eq!(group_line(&run.income_statement, "net_income"), 0);
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
}

#[test]
fn attributed_stock_is_excluded_from_role_residuals_and_shares_mapped_gross_coverage() {
    let mut input = disjoint_intercompany_pairs_input();
    input.members.truncate(2);
    input
        .accounts
        .push(account(3400, "3400", "Retained earnings", 3));
    input.members[0].balances = vec![bal(1000, 1, 100, 0), bal(4300, 1, 0, 100)];
    input.members[1].balances = vec![
        bal(1000, 1, 0, 100),
        bal(5300, 1, 100, 100),
        bal(3400, 1, 100, 0),
    ];
    input.income.members = input.members.clone();
    input.income.members[0].balances = vec![bal(4300, 1, 0, 100)];
    input.income.members[1].balances = vec![bal(5300, 1, 100, 0)];
    input.intercompany_pairs.clear();
    input.intercompany_accounts = vec![4300, 5300];
    let anchor = MatchedIntercompanyPair {
        pair_code: "fee".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        unit_id: 1,
        entity_a: Id128([1; 16]),
        account_a: 4300,
        entity_a_net: 0,
        entity_b: Id128([2; 16]),
        account_b: 5300,
        entity_b_net: 0,
        difference_leg: None,
    };
    let income = MatchedIntercompanyPair {
        entity_a_net: -100,
        entity_b_net: 100,
        ..anchor.clone()
    };
    let attributed = StockIntercompanyPair {
        pair_code: anchor.pair_code.clone(),
        unit_id: 1,
        endpoints: [
            StockIntercompanyEndpoint {
                entity_id: anchor.entity_a,
                source_account_id: 4300,
                retained_account_id: None,
                nominal_net: -100,
                retained_net: 0,
            },
            StockIntercompanyEndpoint {
                entity_id: anchor.entity_b,
                source_account_id: 5300,
                retained_account_id: Some(3400),
                nominal_net: 0,
                retained_net: 100,
            },
        ],
    };
    let run = consolidate_declared_with_stock_attribution(
        &input,
        std::slice::from_ref(&anchor),
        std::slice::from_ref(&income),
        &[],
        std::slice::from_ref(&attributed),
    )
    .unwrap();
    assert_eq!(run.eliminations.len(), 1);
    assert_eq!(run.eliminations[0].code, "ELIM-IC-STOCK-fee-U1");
    assert!(run.eliminations[0].is_balanced());
    assert_eq!(run.income_eliminations.len(), 1);
    assert_eq!(run.income_eliminations[0].code, "ELIM-IC-DECLARED-fee-U1");
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    assert_eq!(group_line(&run.income_statement, "net_income"), 0);

    let missing_income = consolidate_declared_with_stock_attribution(
        &input,
        std::slice::from_ref(&anchor),
        &[],
        &[],
        std::slice::from_ref(&attributed),
    )
    .unwrap_err()
    .to_string();
    assert!(missing_income.contains("same pair in the current income population"));

    let prior = MatchedIntercompanyPair {
        pair_code: "prior-fee".into(),
        ..anchor.clone()
    };
    let opening = OpeningIntercompanyPair {
        pair_code: prior.pair_code.clone(),
        unit_id: 1,
        entity_a: anchor.entity_a,
        source_account_a: 4300,
        account_a: 4300,
        entity_a_net: -100,
        entity_b: anchor.entity_b,
        source_account_b: 5300,
        account_b: 3400,
        entity_b_net: 100,
    };
    let error = consolidate_declared_with_stock_attribution(
        &input,
        &[anchor, prior],
        &[income],
        &[opening],
        &[attributed],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("ordinary, opening and attributed intercompany stock exceed the mapped member population"), "{error}");
}

#[test]
fn declared_pairs_share_endpoints_and_role_residuals_are_eliminated_once() {
    let mut input = disjoint_intercompany_pairs_input();
    input.intercompany_pairs.clear();
    input.intercompany_accounts = vec![1300, 2300];
    input.members.truncate(3);
    input.members[0].balances = vec![bal(1300, 1, 250, 0), bal(1000, 1, 0, 250)];
    input.members[1].balances = vec![bal(1000, 1, 150, 0), bal(2300, 1, 0, 150)];
    input.income.members = input.members.clone();
    let mut pairs = vec![
        declared_pair("first", 1, 2, 100),
        declared_pair("GROUP", 1, 3, 100),
    ];
    let run = consolidate_declared(&input, &pairs, &[]).unwrap();
    assert_eq!(run.matched_pairs.len(), 2);
    assert_eq!(run.eliminations.len(), 3);
    assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
    let residual = run
        .eliminations
        .iter()
        .find(|entry| entry.code == "ELIM-IC-GROUP-U1")
        .unwrap();
    assert_eq!(residual.legs.len(), 2);
    assert_eq!(residual.legs[0].credits, 50);
    assert_eq!(residual.legs[1].debits, 50);
    assert!(
        run.eliminations
            .iter()
            .any(|entry| entry.code == "ELIM-IC-DECLARED-GROUP-U1")
    );
    assert_eq!(
        run.eliminations
            .iter()
            .flat_map(|entry| &entry.legs)
            .filter(|leg| leg.account_id == 1300)
            .map(|leg| leg.credits)
            .sum::<i128>(),
        250,
    );
    assert!(
        totals_with(&input.members, &run.eliminations)
            .unwrap()
            .values()
            .all(|(debits, credits)| debits == credits)
    );
    pairs.reverse();
    input.members.reverse();
    input.income.members.reverse();
    assert_eq!(
        run.canonical_bytes().unwrap(),
        consolidate_declared(&input, &pairs, &[])
            .unwrap()
            .canonical_bytes()
            .unwrap()
    );

    // Ordinary account activity remains when only individual transactions
    // are declared. Whole-account zeroing would erase this external balance.
    input.intercompany_accounts.clear();
    let partial = consolidate_declared(&input, &pairs, &[]).unwrap();
    assert_eq!(partial.eliminations.len(), 2);
    let totals = totals_with(&input.members, &partial.eliminations).unwrap();
    assert_eq!(totals[&(1300, 1)], (250, 200));
    assert_eq!(totals[&(2300, 1)], (200, 250));

    // Leg ordinal orientation changes identity presentation, not amounts.
    for pair in &mut pairs {
        std::mem::swap(&mut pair.entity_a, &mut pair.entity_b);
        std::mem::swap(&mut pair.account_a, &mut pair.account_b);
        std::mem::swap(&mut pair.entity_a_net, &mut pair.entity_b_net);
    }
    let oriented = consolidate_declared(&input, &pairs, &[]).unwrap();
    assert_eq!(oriented.balance_sheet, partial.balance_sheet);
    assert_eq!(oriented.income_statement, partial.income_statement);
    assert_eq!(
        totals_with(&input.members, &oriented.eliminations).unwrap(),
        totals
    );
}

#[test]
fn declared_pairs_refuse_reused_keys_forged_amounts_categories_and_income_endpoints() {
    let mut input = disjoint_intercompany_pairs_input();
    input.intercompany_pairs.clear();
    let original = declared_pair("one", 1, 2, 100);
    assert!(consolidate_declared(&input, &[original.clone(), original.clone()], &[]).is_err());
    for plant in 0..12 {
        let mut pair = original.clone();
        match plant {
            0 => {
                pair.entity_a_net = 101;
                pair.entity_b_net = -101;
            }
            1 => pair.entity_b_net = -99,
            2 => pair.difference_leg = Some((5400, 1)),
            3 => pair.account_b = 4300,
            4 => pair.entity_b = Id128([99; 16]),
            5 => pair.unit_id = 99,
            6 => pair.account_b = 1000,
            7 => pair.account_a = 2000,
            8 => pair.kind = IntercompanyPairKind::ReciprocalRevenueExpense,
            9 => pair.pair_code = " ".into(),
            10 => pair.entity_b = pair.entity_a,
            _ => {
                pair.entity_a_net = i128::MIN;
                pair.entity_b_net = i128::MAX;
            }
        }
        assert!(
            consolidate_declared(&input, &[pair], &[]).is_err(),
            "plant {plant}"
        );
    }
    let mut second = original.clone();
    second.pair_code = "different-key-same-population".into();
    assert!(
        consolidate_declared(&input, &[original.clone(), second], &[]).is_err(),
        "two unique keys cannot consume the same 100-unit population twice"
    );
    let mut income = original.clone();
    income.kind = IntercompanyPairKind::ReciprocalRevenueExpense;
    income.account_a = 4300;
    income.account_b = 5300;
    assert!(consolidate_declared(&input, &[original], &[income]).is_err());
    let aggregate = disjoint_intercompany_pairs_input();
    assert!(
        consolidate_declared(&aggregate, &[], &[]).is_err(),
        "aggregate pair specifications cannot slip into the declared profile"
    );
}

#[test]
fn declared_income_reversal_survives_zero_cumulative_pair_stock() {
    let mut input = disjoint_intercompany_pairs_input();
    input.intercompany_pairs.clear();
    input.members.truncate(2);
    input.members[0].balances = vec![bal(4300, 1, 80, 80), bal(1000, 1, 80, 80)];
    input.members[1].balances = vec![bal(5300, 1, 80, 80), bal(1000, 1, 80, 80)];
    input.income.members = input.members.clone();
    input.income.members[0].balances = vec![bal(4300, 1, 80, 0), bal(1000, 1, 0, 80)];
    input.income.members[1].balances = vec![bal(5300, 1, 0, 80), bal(1000, 1, 80, 0)];
    let stock = MatchedIntercompanyPair {
        pair_code: "prior-period-fee".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        unit_id: 1,
        entity_a: Id128([1; 16]),
        account_a: 4300,
        entity_a_net: 0,
        entity_b: Id128([2; 16]),
        account_b: 5300,
        entity_b_net: 0,
        difference_leg: None,
    };
    let income = MatchedIntercompanyPair {
        entity_a_net: 80,
        entity_b_net: -80,
        ..stock.clone()
    };
    let run = consolidate_declared(&input, &[stock], &[income]).unwrap();
    assert!(run.matched_pairs.is_empty());
    assert!(run.eliminations.is_empty());
    assert_eq!(run.income_eliminations.len(), 1);
    assert_eq!(run.income_eliminations[0].legs[0].credits, 80);
    assert_eq!(run.income_eliminations[0].legs[1].debits, 80);
    let totals = totals_with(&input.income.members, &run.income_eliminations).unwrap();
    assert_eq!(totals[&(4300, 1)], (80, 80));
    assert_eq!(totals[&(5300, 1)], (80, 80));
}

#[test]
fn aggregate_intercompany_pair_endpoints_are_exclusive_even_when_zero() {
    for balance_mode in ["nonzero", "zero", "absent"] {
        let mut input = disjoint_intercompany_pairs_input();
        for member in &mut input.members {
            match balance_mode {
                "zero" => {
                    for balance in &mut member.balances {
                        balance.debits = 0;
                        balance.credits = 0;
                    }
                }
                "absent" => member.balances.clear(),
                _ => {}
            }
        }
        let mut permuted_members = input.members.clone();
        permuted_members.reverse();
        for member in &mut permuted_members {
            member.balances.reverse();
        }

        for reuse_a in [true, false] {
            let first = &input.intercompany_pairs[0];
            let (entity, account) = if reuse_a {
                (first.entity_a, first.account_a)
            } else {
                (first.entity_b, first.account_b)
            };
            let expected = ConcordatError::Input(format!(
                "intercompany account {account:032x} for entity {} is assigned to both pair `pair-a` and `pair-b`; each entity/account endpoint may belong to only one aggregate pair",
                entity.to_hex()
            ));
            for reverse_first in [false, true] {
                for reverse_second in [false, true] {
                    let mut pairs = input.intercompany_pairs.clone();
                    if reuse_a {
                        pairs[1].entity_a = entity;
                        pairs[1].account_a = account;
                    } else {
                        pairs[1].entity_b = entity;
                        pairs[1].account_b = account;
                    }
                    for (pair, reverse) in pairs.iter_mut().zip([reverse_first, reverse_second]) {
                        if reverse {
                            std::mem::swap(&mut pair.entity_a, &mut pair.entity_b);
                            std::mem::swap(&mut pair.account_a, &mut pair.account_b);
                        }
                    }
                    assert_eq!(
                        match_intercompany_pairs(&input.members, &pairs, &[1]),
                        Err(expected.clone()),
                        "{balance_mode}, reuse_a={reuse_a}, reversed={reverse_first}/{reverse_second}"
                    );
                    pairs.reverse();
                    assert_eq!(
                        match_intercompany_pairs(&permuted_members, &pairs, &[1]),
                        Err(expected.clone()),
                        "permuting input must preserve the endpoint conflict"
                    );
                }
            }
        }
    }
}

#[test]
fn consolidation_rejects_reused_pair_endpoint_masked_by_another_entity() {
    let input = disjoint_intercompany_pairs_input();

    // A and D each hold a receivable of 100; B and C each owe 100. Shared
    // chart account IDs are valid when the entity/account cells are distinct.
    let run = consolidate(&input).expect("disjoint pairs on a shared chart");
    assert_eq!(run.matched_pairs.len(), 2);
    assert_eq!(run.eliminations.len(), 2);
    assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
    let mut legs: Vec<_> = run
        .eliminations
        .iter()
        .flat_map(|entry| &entry.legs)
        .map(|leg| {
            (
                leg.entity_id,
                leg.account_id,
                leg.unit_id,
                leg.debits,
                leg.credits,
            )
        })
        .collect();
    legs.sort_unstable();
    assert_eq!(
        legs,
        vec![
            (Id128([1; 16]), 1300, 1, 0, 100),
            (Id128([2; 16]), 2300, 1, 100, 0),
            (Id128([3; 16]), 2300, 1, 100, 0),
            (Id128([4; 16]), 1300, 1, 0, 100),
        ]
    );
    assert!(
        totals_with(&input.members, &run.eliminations)
            .unwrap()
            .values()
            .all(|(debits, credits)| debits == credits)
    );

    // Replacing D with A eliminates A twice and ignores D. The account-level
    // totals still net to zero, so the final aggregate zero check alone
    // cannot detect the incorrect source attribution.
    let mut reused = input.clone();
    reused.intercompany_pairs[1].entity_a = Id128([1; 16]);
    let expected = ConcordatError::Input(format!(
        "intercompany account {:032x} for entity {} is assigned to both pair `pair-a` and `pair-b`; each entity/account endpoint may belong to only one aggregate pair",
        1300,
        Id128([1; 16]).to_hex()
    ));
    assert_eq!(consolidate(&reused).unwrap_err(), expected);

    let mut permuted = input;
    permuted.intercompany_pairs.reverse();
    permuted.members.reverse();
    permuted.income.members.reverse();
    for member in &mut permuted.members {
        member.balances.reverse();
    }
    assert_eq!(
        run.canonical_bytes().unwrap(),
        consolidate(&permuted).unwrap().canonical_bytes().unwrap()
    );
}

#[test]
fn intercompany_pairs_eliminations_and_consolidated_equity_reconcile_exactly() {
    let parent = Id128([0x01; 16]);
    let sub = Id128([0x02; 16]);
    let group_book = Id128([0x10; 16]);

    // Parent (80% owner of Sub, Sub stock = 500 -> Parent investment = 400, NCI on
    // capital = 100; the NCI also owns 20% of Sub's 50 of earnings, so NCI = 110):
    // Assets: Cash 1100 (Dr), IC Due From Sub 150 (Dr), Investment in Sub 400 (Dr) = 1650
    // Liabilities: AP 200 (Cr)
    // Equity: Common Stock 1000 (Cr)
    // Revenue: External 500 (Cr), IC Revenue 120 (Cr)
    // Expense: Operating 170 (Dr)
    // Check: Dr = 1100 + 150 + 400 + 170 = 1820; Cr = 200 + 1000 + 500 + 120 = 1820.
    let parent_member = EntityMemberInput {
        entity_id: parent,
        book_id: Id128([0x0a; 16]),
        known_at: 42,
        balances: vec![
            bal(1000, 1, 1_100, 0),
            bal(1300, 1, 150, 0),
            bal(1500, 1, 400, 0),
            bal(2000, 1, 0, 200),
            bal(3000, 1, 0, 1_000),
            bal(4000, 1, 0, 500),
            bal(4300, 1, 0, 120),
            bal(5000, 1, 170, 0),
        ],
    };

    // Subsidiary:
    // Assets: Cash 750 (Dr)
    // Liabilities: AP 50 (Cr), IC Due To Parent 150 (Cr)
    // Equity: Sub Common Stock 500 (Cr)
    // Revenue: External 250 (Cr)
    // Expense: Operating 80 (Dr), IC Expense 118 (Dr) [2 USD FX difference within bound 5]
    // Check: Dr = 750 + 80 + 118 = 948; Cr = 50 + 150 + 500 + 248 (let's make External Rev 248 so Dr==Cr).
    let sub_member = EntityMemberInput {
        entity_id: sub,
        book_id: Id128([0x0b; 16]),
        known_at: 42,
        balances: vec![
            bal(1000, 1, 750, 0),
            bal(2000, 1, 0, 50),
            bal(2300, 1, 0, 150),
            bal(3100, 1, 0, 500),
            bal(4000, 1, 0, 248),
            bal(5000, 1, 80, 0),
            bal(5300, 1, 118, 0),
        ],
    };

    let input = ConsolidationInput {
        consolidation_book_id: group_book,
        branch_id: Id128::TRUNK,
        known_at: 42,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: consolidation_chart(),
        units: vec![1],
        members: vec![parent_member.clone(), sub_member.clone()],
        intercompany_pairs: vec![
            IntercompanyPairSpec {
                pair_code: "IC-AR-AP".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub,
                account_b: 2300,
                difference_account: None,
                max_fx_residual: 0,
            },
            IntercompanyPairSpec {
                pair_code: "IC-REV-EXP".into(),
                kind: IntercompanyPairKind::ReciprocalRevenueExpense,
                entity_a: parent,
                account_a: 4300,
                entity_b: sub,
                account_b: 5300,
                difference_account: Some(5400),
                max_fx_residual: 5,
            },
        ],
        intercompany_accounts: vec![],
        ownership: vec![OwnershipSpec {
            parent_entity: parent,
            subsidiary_entity: sub,
            ownership_bps: 8_000,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3100],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        }],
        // Every movement fell in the period: its activity is the stock.
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members: vec![parent_member, sub_member],
        },
    };

    let run = consolidate(&input).expect("consolidation succeeds");
    assert_eq!(run.matched_pairs.len(), 2);
    assert_eq!(run.eliminations.len(), 4);
    // The income statement carries the revenue/expense pair and the
    // NCI's 10 of the period's earnings.
    let income_codes: Vec<&str> = run
        .income_eliminations
        .iter()
        .map(|e| e.code.as_str())
        .collect();
    assert_eq!(
        income_codes,
        vec![
            "ELIM-IC-IC-REV-EXP-U1".to_string(),
            format!("ELIM-NCI-{}-U1", sub.to_hex())
        ]
    );
    assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
    let nci = run
        .eliminations
        .iter()
        .find(|e| e.code.starts_with("ELIM-NCI-"))
        .expect("NCI allocation");
    assert_eq!(
        nci.legs
            .iter()
            .map(|l| (l.account_id, l.debits, l.credits))
            .collect::<Vec<_>>(),
        vec![(5900, 10, 0), (3200, 0, 10)]
    );

    // Consolidated Cash = 1100 + 750 = 1850; IC Due From & Investment in Sub eliminated to 0!
    let bs_line = |code: &str| -> i128 {
        run.balance_sheet
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    let is_line = |code: &str| -> i128 {
        run.income_statement
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    assert_eq!(bs_line("assets"), 1_850);
    assert_eq!(bs_line("liabilities"), 250);
    // Equity = Parent Common Stock (1000) + NCI (100 on capital + 10 of earnings) = 1110
    assert_eq!(bs_line("equity"), 1_110);
    // Consolidated net income = External Rev (500 + 248 = 748) - Operating Exp (170 + 80 = 250)
    // + IC FX Gain (2) = 500, of which 10 is attributable to the NCI: 490 to the parent.
    assert_eq!(is_line("revenue"), 748);
    assert_eq!(is_line("expense"), 258);
    assert_eq!(is_line("net_income"), 490);
    assert_eq!(bs_line("unclosed_earnings"), 490);
    assert_eq!(bs_line("total_equity"), 1_600);
    assert_eq!(bs_line("balance_check"), 0);

    let eq = &run.equity_reconciliations[0];
    assert_eq!(eq.parent_total_equity, 1_450); // 1000 stock + (620 rev - 170 exp)
    assert_eq!(eq.subsidiaries_total_equity, 550); // 500 stock + (248 rev - 198 exp)
    // -500 sub stock, 0 net P&L impact of the IC pairs (IC rev 120 Dr, IC exp 118 Cr,
    // FX diff 2 Cr), and -10 charged to the NCI income allocation.
    assert_eq!(eq.equity_eliminations, -510);
    assert_eq!(eq.non_controlling_interest_equity, 110);
    assert_eq!(eq.controlling_interest_equity, 1_490);
    assert_eq!(eq.consolidated_total_equity, 1_600);

    // Determinism: permuting member and balance order yields identical canonical bytes and digest.
    let digest_a = run.digest().unwrap();
    let mut permuted = input.clone();
    permuted.members.reverse();
    permuted.members[0].balances.reverse();
    permuted.intercompany_pairs.reverse();
    let run_b = consolidate(&permuted).unwrap();
    assert_eq!(
        run.canonical_bytes().unwrap(),
        run_b.canonical_bytes().unwrap()
    );
    assert_eq!(digest_a, run_b.digest().unwrap());
}

/// One chart shared by three entities (a multi-entity book): the group's
/// intercompany accounts eliminate as one entry, one investment account
/// carries both subsidiaries, and the 80%-owned subsidiary's earnings
/// and losses are shared with its NCI.
#[test]
fn a_shared_chart_group_eliminates_its_intercompany_accounts_and_shares_earnings_with_the_nci() {
    let (p, s1, s2) = (Id128([1; 16]), Id128([2; 16]), Id128([3; 16]));
    let member = |entity_id, balances| EntityMemberInput {
        entity_id,
        book_id: Id128([0x0a; 16]),
        known_at: 7,
        balances,
    };
    // P: capital 1000, investment 400 (80% of S1's 500) + 200 (100% of S2's 200),
    // IC due from S1 30, IC revenue 30 (a fee charged to S1), cash 400.
    // S1: capital 500, revenue 100, expense 40 + IC fee 30 (earnings 30), IC due to P 30.
    // S2: capital 200, expense 25 (a loss of 25).
    let members = vec![
        member(
            p,
            vec![
                bal(1000, 1, 400, 0),
                bal(1300, 1, 30, 0),
                bal(1500, 1, 600, 0),
                bal(3000, 1, 0, 1_000),
                bal(4300, 1, 0, 30),
            ],
        ),
        member(
            s1,
            vec![
                bal(1000, 1, 560, 0),
                bal(2300, 1, 0, 30),
                bal(3000, 1, 0, 500),
                bal(4000, 1, 0, 100),
                bal(5000, 1, 40, 0),
                bal(5300, 1, 30, 0),
            ],
        ),
        member(
            s2,
            vec![
                bal(1000, 1, 175, 0),
                bal(3000, 1, 0, 200),
                bal(5000, 1, 25, 0),
            ],
        ),
    ];
    let link = |subsidiary_entity, ownership_bps| OwnershipSpec {
        parent_entity: p,
        subsidiary_entity,
        ownership_bps,
        investment_account_id: 1500,
        subsidiary_equity_account_ids: vec![3000],
        nci_equity_account_id: Some(3200),
        nci_income_account_id: Some(5900),
        rounding_law: RoundingLaw::HalfEven,
        acquisition_allocation: None,
    };
    let input = ConsolidationInput {
        consolidation_book_id: Id128([0x10; 16]),
        branch_id: Id128::TRUNK,
        known_at: 7,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: consolidation_chart(),
        units: vec![1],
        members: members.clone(),
        intercompany_pairs: vec![],
        intercompany_accounts: vec![1300, 2300, 4300, 5300],
        ownership: vec![link(s1, 8_000), link(s2, 10_000)],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members,
        },
    };
    let run = consolidate(&input).expect("the group consolidates");
    let codes: Vec<&str> = run.eliminations.iter().map(|e| e.code.as_str()).collect();
    assert_eq!(
        codes,
        vec![
            "ELIM-IC-GROUP-U1".to_string(),
            format!("ELIM-EQ-{}-U1", s1.to_hex()),
            format!("ELIM-NCI-{}-U1", s1.to_hex()),
            format!("ELIM-EQ-{}-U1", s2.to_hex()),
        ]
    );
    assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
    assert_eq!(
        run.income_eliminations
            .iter()
            .map(|e| e.code.clone())
            .collect::<Vec<_>>(),
        vec![
            "ELIM-IC-GROUP-U1".to_string(),
            format!("ELIM-NCI-{}-U1", s1.to_hex()),
        ]
    );
    assert!(
        run.income_eliminations
            .iter()
            .all(EliminationEntry::is_balanced)
    );
    let legs = |code: &str| -> Vec<(Id128, u128, i128, i128)> {
        run.eliminations
            .iter()
            .find(|e| e.code == code)
            .unwrap()
            .legs
            .iter()
            .map(|l| (l.entity_id, l.account_id, l.debits, l.credits))
            .collect()
    };
    assert_eq!(
        legs("ELIM-IC-GROUP-U1"),
        vec![
            (p, 1300, 0, 30),
            (s1, 2300, 30, 0),
            (p, 4300, 30, 0),
            (s1, 5300, 0, 30),
        ]
    );
    // 80% of S1's 500 of capital is 400 against the investment; 100 is NCI.
    assert_eq!(
        legs(&format!("ELIM-EQ-{}-U1", s1.to_hex())),
        vec![(s1, 3000, 500, 0), (p, 1500, 0, 400), (s1, 3200, 0, 100)]
    );
    // S1 earned 30: 20% (6) is the NCI's.
    assert_eq!(
        legs(&format!("ELIM-NCI-{}-U1", s1.to_hex())),
        vec![(s1, 5900, 6, 0), (s1, 3200, 0, 6)]
    );
    // S2 is wholly owned: its loss stays with the parent, and no NCI arises.
    assert_eq!(
        legs(&format!("ELIM-EQ-{}-U1", s2.to_hex())),
        vec![(s2, 3000, 200, 0), (p, 1500, 0, 200)]
    );
    let line = |statement: &Statement, code: &str| {
        statement
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    // Cash 400 + 560 + 175; the IC balances and the investment eliminate.
    assert_eq!(line(&run.balance_sheet, "assets"), 1_135);
    assert_eq!(line(&run.balance_sheet, "liabilities"), 0);
    assert_eq!(line(&run.balance_sheet, "equity"), 1_106);
    // Group earnings: P 30 + S1 30 - S2 25 = 35, less the IC fee both ways,
    // less the NCI's 6: 29 attributable to the parent.
    assert_eq!(line(&run.income_statement, "revenue"), 100);
    assert_eq!(line(&run.income_statement, "expense"), 71);
    assert_eq!(line(&run.income_statement, "net_income"), 29);
    assert_eq!(line(&run.balance_sheet, "total_equity"), 1_135);
    assert_eq!(line(&run.balance_sheet, "balance_check"), 0);
    let eq = &run.equity_reconciliations[0];
    assert_eq!(eq.parent_total_equity, 1_030);
    assert_eq!(eq.subsidiaries_total_equity, 530 + 175);
    assert_eq!(eq.equity_eliminations, -700 - 6);
    assert_eq!(eq.non_controlling_interest_equity, 106);
    assert_eq!(eq.controlling_interest_equity, 1_029);
    assert_eq!(eq.consolidated_total_equity, 1_135);

    // A loss is shared too: S1 at a loss of 20 gives the NCI -4.
    let mut losing = input.clone();
    losing.members[1].balances[3] = bal(4000, 1, 0, 50);
    losing.members[1].balances[0] = bal(1000, 1, 510, 0);
    losing.income.members = losing.members.clone();
    let run = consolidate(&losing).expect("a loss consolidates");
    assert_eq!(
        run.eliminations
            .iter()
            .find(|e| e.code.starts_with(&format!("ELIM-NCI-{}", s1.to_hex())))
            .unwrap()
            .legs
            .iter()
            .map(|l| (l.account_id, l.debits, l.credits))
            .collect::<Vec<_>>(),
        vec![(5900, 0, 4), (3200, 4, 0)]
    );
    assert_eq!(
        run.equity_reconciliations[0].non_controlling_interest_equity,
        96
    );

    // Planted: the fee booked by P alone. Its due-from and its revenue
    // would cancel in one set; the balances alone are 30 out.
    let mut one_sided = input.clone();
    one_sided.members[1]
        .balances
        .retain(|b| b.account_id != 2300 && b.account_id != 5300);
    assert!(matches!(
        consolidate(&one_sided),
        Err(ConcordatError::UnmatchedIntercompanyGroup { unit_id: 1, residual: 30, ref nets })
            if nets == &vec![(p, 1300, 30)]
    ));
    // Planted: an investment of 590 is not 80% of 500 plus 100% of 200.
    let mut short = input.clone();
    short.members[0].balances[2] = bal(1500, 1, 590, 0);
    short.members[0].balances[0] = bal(1000, 1, 410, 0);
    assert!(matches!(
        consolidate(&short),
        Err(ConcordatError::InvestmentEquityMismatch {
            investment_balance: 590,
            expected_controlling_equity: 600,
            ref subsidiaries,
            ..
        }) if subsidiaries == &vec![s1, s2]
    ));
    // Planted: the NCI's share of earnings needs its allocation account.
    let mut no_income = input.clone();
    no_income.ownership[0].nci_income_account_id = None;
    assert!(matches!(
        consolidate(&no_income),
        Err(ConcordatError::Input(ref m)) if m.contains("nci_income_account_id")
    ));
    // Planted: an account cannot be both a group account and a pair's.
    let mut both = input;
    both.intercompany_pairs.push(IntercompanyPairSpec {
        pair_code: "X".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        entity_a: p,
        account_a: 1300,
        entity_b: s1,
        account_b: 2300,
        difference_account: None,
        max_fx_residual: 0,
    });
    assert!(matches!(
        consolidate(&both),
        Err(ConcordatError::Input(ref m)) if m.contains("both a group account")
    ));
}

/// A partly owned subsidiary with retained earnings from earlier years and
/// earnings for the year so far, of which the period holds only some. The
/// NCI's share of the reserves is reclassified within equity, its share of
/// the unclosed earnings is charged on the balance sheet, and the income
/// statement shows the period's activity with the NCI's share of it.
#[test]
fn reserves_reach_the_nci_through_equity_and_the_income_statement_is_the_periods() {
    let (p, s) = (Id128([1; 16]), Id128([2; 16]));
    let mut chart = consolidation_chart();
    chart.push(account(3300, "3300", "Retained Earnings", 3));
    let member = |entity_id, balances| EntityMemberInput {
        entity_id,
        book_id: Id128([0x0a; 16]),
        known_at: 9,
        balances,
    };
    // S: capital 500, retained earnings 40 from earlier years, and 100 of
    // revenue less 70 of expense so far this year; March alone is 20 - 10.
    let stock = vec![
        member(
            p,
            vec![
                bal(1000, 1, 600, 0),
                bal(1500, 1, 400, 0),
                bal(3000, 1, 0, 1_000),
            ],
        ),
        member(
            s,
            vec![
                bal(1000, 1, 570, 0),
                bal(3100, 1, 0, 500),
                bal(3300, 1, 0, 40),
                bal(4000, 1, 0, 100),
                bal(5000, 1, 70, 0),
            ],
        ),
    ];
    let march = vec![
        member(p, vec![]),
        member(
            s,
            vec![
                bal(1000, 1, 20, 10),
                bal(4000, 1, 0, 20),
                bal(5000, 1, 10, 0),
            ],
        ),
    ];
    let input = ConsolidationInput {
        consolidation_book_id: Id128([0x10; 16]),
        branch_id: Id128::TRUNK,
        known_at: 9,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: chart,
        units: vec![1],
        members: stock,
        intercompany_pairs: vec![],
        intercompany_accounts: vec![],
        ownership: vec![OwnershipSpec {
            parent_entity: p,
            subsidiary_entity: s,
            ownership_bps: 8_000,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3100],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        }],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members: march,
        },
    };
    let run = consolidate(&input).expect("consolidates");
    let legs = |list: &[EliminationEntry], code: String| -> Vec<(u128, i128, i128)> {
        list.iter()
            .find(|e| e.code == code)
            .unwrap_or_else(|| panic!("{code}"))
            .legs
            .iter()
            .map(|l| (l.account_id, l.debits, l.credits))
            .collect()
    };
    let hex = s.to_hex();
    assert_eq!(run.eliminations.len(), 3);
    assert_eq!(
        legs(&run.eliminations, format!("ELIM-EQ-{hex}-U1")),
        vec![(3100, 500, 0), (1500, 0, 400), (3200, 0, 100)]
    );
    // 20% of the 40 of reserves moves to the NCI within equity.
    assert_eq!(
        legs(&run.eliminations, format!("ELIM-NCI-RES-{hex}-U1")),
        vec![(3300, 8, 0), (3200, 0, 8)]
    );
    // 20% of the year's unclosed 30 is charged to the NCI's income.
    assert_eq!(
        legs(&run.eliminations, format!("ELIM-NCI-{hex}-U1")),
        vec![(5900, 6, 0), (3200, 0, 6)]
    );
    // The income statement carries 20% of March's 10.
    assert_eq!(run.income_eliminations.len(), 1);
    assert_eq!(
        legs(&run.income_eliminations, format!("ELIM-NCI-{hex}-U1")),
        vec![(5900, 2, 0), (3200, 0, 2)]
    );
    let line = |statement: &Statement, code: &str| {
        statement
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    assert_eq!(line(&run.balance_sheet, "assets"), 1_170);
    // P's 1000, S's reserves less the NCI's 8, and the NCI's 114.
    assert_eq!(line(&run.balance_sheet, "equity"), 1_146);
    assert_eq!(line(&run.balance_sheet, "unclosed_earnings"), 24);
    assert_eq!(line(&run.balance_sheet, "total_equity"), 1_170);
    assert_eq!(line(&run.balance_sheet, "balance_check"), 0);
    assert_eq!(line(&run.income_statement, "revenue"), 20);
    assert_eq!(line(&run.income_statement, "expense"), 12);
    assert_eq!(line(&run.income_statement, "net_income"), 8);
    assert_eq!(
        run.income_statement.columns[0].effective_from,
        Some(DateDay(60))
    );
    let eq = &run.equity_reconciliations[0];
    assert_eq!(
        (
            eq.parent_total_equity,
            eq.subsidiaries_total_equity,
            eq.equity_eliminations,
            eq.non_controlling_interest_equity,
            eq.controlling_interest_equity,
            eq.consolidated_total_equity
        ),
        (1_000, 570, -514, 114, 1_056, 1_170)
    );

    // Planted: the income statement's members must be the group's.
    let mut stranger = input;
    stranger.income.members[0].entity_id = Id128([9; 16]);
    assert!(matches!(
        consolidate(&stranger),
        Err(ConcordatError::Input(ref m)) if m.contains("must be the consolidation's members")
    ));
}

fn tiered_input() -> ConsolidationInput {
    // Deliberately non-topological ids and input order: P=1, S=9, T=3.
    let (p, s, t) = (Id128([1; 16]), Id128([9; 16]), Id128([3; 16]));
    let member = |entity_id, balances| EntityMemberInput {
        entity_id,
        book_id: Id128([0x31; 16]),
        known_at: 12,
        balances,
    };
    let mut accounts = consolidation_chart();
    accounts.push(account(3300, "3300", "Retained Earnings", 3));
    let link = |parent_entity, subsidiary_entity, ownership_bps| OwnershipSpec {
        parent_entity,
        subsidiary_entity,
        ownership_bps,
        investment_account_id: 1500,
        subsidiary_equity_account_ids: vec![3100],
        nci_equity_account_id: Some(3200),
        nci_income_account_id: Some(5900),
        rounding_law: RoundingLaw::HalfEven,
        acquisition_allocation: None,
    };
    ConsolidationInput {
        consolidation_book_id: Id128([0x32; 16]),
        branch_id: Id128::TRUNK,
        known_at: 12,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts,
        units: vec![1],
        members: vec![
            member(
                s,
                vec![
                    bal(1000, 1, 410, 0),
                    bal(1500, 1, 150, 0),
                    bal(3100, 1, 0, 500),
                    bal(3300, 1, 0, 40),
                    bal(4000, 1, 0, 20),
                ],
            ),
            member(
                t,
                vec![
                    bal(1000, 1, 380, 0),
                    bal(3100, 1, 0, 200),
                    bal(3300, 1, 0, 80),
                    bal(4000, 1, 0, 100),
                ],
            ),
            member(
                p,
                vec![
                    bal(1000, 1, 600, 0),
                    bal(1500, 1, 400, 0),
                    bal(3000, 1, 0, 1_000),
                ],
            ),
        ],
        intercompany_pairs: vec![],
        intercompany_accounts: vec![],
        ownership: vec![link(s, t, 7_500), link(p, s, 8_000)],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members: vec![
                member(t, vec![bal(1000, 1, 40, 0), bal(4000, 1, 0, 40)]),
                member(p, vec![]),
                member(s, vec![bal(1000, 1, 10, 0), bal(4000, 1, 0, 10)]),
            ],
        },
    }
}

fn group_line(statement: &Statement, code: &str) -> i128 {
    statement
        .lines
        .iter()
        .find(|line| line.code == code && line.unit_id == 1)
        .unwrap()
        .amounts[0]
}

#[test]
fn tiered_nci_attributes_descendant_earnings_and_reserves_without_double_counting_capital() {
    let input = tiered_input();
    let run = consolidate(&input).unwrap();
    // S has 500 capital, 40 reserves and 20 unclosed earnings; T has
    // 200 capital, 80 reserves and 100 unclosed earnings. P owns 80% S,
    // S owns 75% T. Capital NCI remains 100+50, not an effective-stake
    // reallocation of capital already financed by S's investment.
    // T passes 60 reserves and 75 earnings to S. S's minority receives
    // 20 of its combined 100 reserves, and 19 of its combined 95 earnings.
    let eq = &run.equity_reconciliations[0];
    assert_eq!(eq.non_controlling_interest_equity, 150 + 20 + 20 + 25 + 19);
    assert_eq!(eq.controlling_interest_equity, 1_156);
    assert_eq!(eq.consolidated_total_equity, 1_390);
    assert_eq!(group_line(&run.balance_sheet, "unclosed_earnings"), 76);
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    // March holds S=10, T=40: T's NCI=10; S's NCI=(10+30)*20%=8.
    assert_eq!(group_line(&run.income_statement, "net_income"), 32);
    let s = Id128([9; 16]);
    let s_income = run
        .income_eliminations
        .iter()
        .find(|entry| entry.code == format!("ELIM-NCI-{}-U1", s.to_hex()))
        .unwrap();
    assert_eq!(s_income.legs[0].debits, 8);
    assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
    assert!(
        run.income_eliminations
            .iter()
            .all(EliminationEntry::is_balanced)
    );

    let mut permuted = input;
    permuted.members.reverse();
    permuted.accounts.reverse();
    permuted.ownership.reverse();
    permuted.income.members.reverse();
    for member in &mut permuted.members {
        member.balances.reverse();
    }
    assert_eq!(
        run.canonical_bytes().unwrap(),
        consolidate(&permuted).unwrap().canonical_bytes().unwrap()
    );
}

#[test]
fn tiered_nci_preserves_wholly_owned_links_and_shares_losses_and_reserve_deficits() {
    // (P stake, S stake, P investment, S investment, NCI equity,
    //  consolidated equity, period controlling income).
    for (parent_bps, child_bps, p_investment, s_investment, nci, equity, income) in [
        (10_000, 7_500, 500, 150, 95, 1_290, 40),
        (8_000, 10_000, 400, 200, 148, 1_340, 40),
        (10_000, 10_000, 500, 200, 0, 1_240, 50),
    ] {
        let mut input = tiered_input();
        input.ownership[0].ownership_bps = child_bps;
        input.ownership[1].ownership_bps = parent_bps;
        input.members[0].balances[0] = bal(1000, 1, 560 - s_investment, 0);
        input.members[0].balances[1] = bal(1500, 1, s_investment, 0);
        input.members[2].balances[0] = bal(1000, 1, 1_000 - p_investment, 0);
        input.members[2].balances[1] = bal(1500, 1, p_investment, 0);
        let run = consolidate(&input).unwrap();
        assert_eq!(
            run.equity_reconciliations[0].non_controlling_interest_equity,
            nci
        );
        assert_eq!(
            run.equity_reconciliations[0].consolidated_total_equity,
            equity
        );
        assert_eq!(group_line(&run.income_statement, "net_income"), income);
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    }
    let mut losing = tiered_input();
    losing.members[1].balances = vec![
        bal(1000, 1, 20, 0),
        bal(3100, 1, 0, 200),
        bal(3300, 1, 80, 0),
        bal(5000, 1, 100, 0),
    ];
    losing.income.members[0].balances = vec![bal(1000, 1, 0, 40), bal(5000, 1, 40, 0)];
    let run = consolidate(&losing).unwrap();
    assert_eq!(
        run.equity_reconciliations[0].non_controlling_interest_equity,
        90
    );
    assert_eq!(
        run.equity_reconciliations[0].consolidated_total_equity,
        1_030
    );
    assert_eq!(group_line(&run.balance_sheet, "unclosed_earnings"), -44);
    assert_eq!(group_line(&run.income_statement, "net_income"), -16);
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
}

#[test]
fn tiered_nci_rounds_each_combined_link_basis_and_preserves_inherited_reserve_classification() {
    for (parent_bps, child_bps, own_earnings, child_earnings, p_investment, income, nci) in [
        // 2 * 75% rounds to 2 at each link. Multiplying the stakes
        // before rounding would incorrectly reduce the controlling 2 to 1.
        (7_500, 7_500, 0, 2, 375, 2, 175),
        // S's combined basis 1+round(3*75%)=3 rounds to 2 at 50%.
        // Splitting S's own 1 separately would incorrectly yield only 1.
        (5_000, 7_500, 1, 3, 250, 2, 302),
    ] {
        let mut input = tiered_input();
        input.ownership[0].ownership_bps = child_bps;
        input.ownership[1].ownership_bps = parent_bps;
        input.members[0].balances = vec![
            bal(1000, 1, 350 + own_earnings, 0),
            bal(1500, 1, 150, 0),
            bal(3100, 1, 0, 500),
            bal(4000, 1, 0, own_earnings),
        ];
        input.members[1].balances = vec![
            bal(1000, 1, 200 + child_earnings, 0),
            bal(3100, 1, 0, 200),
            bal(4000, 1, 0, child_earnings),
        ];
        input.members[2].balances[0] = bal(1000, 1, 1_000 - p_investment, 0);
        input.members[2].balances[1] = bal(1500, 1, p_investment, 0);
        input.income.members = input.members.clone();
        let run = consolidate(&input).unwrap();
        assert_eq!(group_line(&run.income_statement, "net_income"), income);
        assert_eq!(
            run.equity_reconciliations[0].non_controlling_interest_equity,
            nci
        );
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    }
    let mut input = tiered_input();
    // T's reserve account is S's capital account. Only T's own capital
    // is excluded when its native basis is classified; its controlling
    // reserve stays a reserve when passed through S.
    input.ownership[0].subsidiary_equity_account_ids = vec![3000];
    input.members[1].balances[1] = bal(3000, 1, 0, 200);
    input.members[1].balances[2] = bal(3100, 1, 0, 80);
    let run = consolidate(&input).unwrap();
    assert_eq!(
        run.equity_reconciliations[0].non_controlling_interest_equity,
        234
    );
    assert_eq!(
        run.equity_reconciliations[0].controlling_interest_equity,
        1_156
    );
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
}

#[test]
fn tiered_nci_refuses_invalid_ownership_graphs_and_bounds_actual_attribution_work() {
    let valid = tiered_input();
    let mut cycle = valid.clone();
    let mut link = cycle.ownership[0].clone();
    link.parent_entity = Id128([3; 16]);
    link.subsidiary_entity = Id128([1; 16]);
    cycle.ownership.push(link);
    assert!(
        matches!(consolidate(&cycle), Err(ConcordatError::Input(message)) if message.contains("ownership cycle"))
    );
    let mut duplicate = valid.clone();
    let mut link = duplicate.ownership[0].clone();
    link.parent_entity = Id128([1; 16]);
    duplicate.ownership.push(link);
    assert!(
        matches!(consolidate(&duplicate), Err(ConcordatError::Input(message)) if message.contains("duplicate ownership"))
    );
    for (parent, child, stake, expected) in [
        (Id128([9; 16]), Id128([9; 16]), 7_500, "cannot own itself"),
        (Id128([8; 16]), Id128([3; 16]), 7_500, "outside members"),
        (Id128([9; 16]), Id128([3; 16]), 0, "ownership_bps"),
    ] {
        let mut invalid = valid.clone();
        invalid.ownership[0].parent_entity = parent;
        invalid.ownership[0].subsidiary_entity = child;
        invalid.ownership[0].ownership_bps = stake;
        assert!(
            matches!(consolidate(&invalid), Err(ConcordatError::Input(message)) if message.contains(expected))
        );
    }
    assert_eq!(
        fa_registry::limits_embedded().unwrap()["max_consolidation_nci_attribution_cells"],
        MAX_NCI_ATTRIBUTION_CELLS as u64
    );
    let accounts = valid.accounts.iter().map(|a| (a.id, a)).collect();
    let entities = valid.members.iter().map(|m| m.entity_id).collect();
    let links = valid.ownership.iter().collect::<Vec<_>>();
    let order = ownership_attribution_order(&links, &entities).unwrap();
    let stock = nets_of(&valid.members, &accounts, &valid.units, "stock").unwrap();
    let income = nets_of(&valid.income.members, &accounts, &valid.units, "income").unwrap();
    // Four stock buckets and two activity buckets, including inherited
    // contributions combined into each intermediate's existing bucket.
    for budget in [5, 6, 7] {
        let mut remaining = budget;
        attribute_nci(&stock, &accounts, &order, true, &mut remaining).unwrap();
        let result = attribute_nci(&income, &accounts, &order, false, &mut remaining);
        if budget == 5 {
            assert!(
                matches!(result, Err(ConcordatError::Input(message)) if message.contains("max_consolidation_nci_attribution_cells"))
            );
        } else {
            assert!(result.is_ok());
            assert_eq!(remaining, budget - 6);
        }
    }
}

#[test]
fn book_to_book_bridge_explains_every_difference_by_rule_version_and_m1_m3_reason() {
    let parent_book = Id128([0x21; 16]);
    let tax_book = Id128([0x22; 16]);
    let depreciation_rule = Oid([0xa1; 32]);
    let meals_rule = Oid([0xb2; 32]);
    let accounts = vec![
        account(1000, "1000", "Cash", 1),
        account(1600, "1600", "Accumulated Depreciation", 1),
        account(3000, "3000", "Retained Earnings", 3),
        account(5100, "5100", "Meals and Entertainment", 5),
        account(5200, "5200", "Depreciation Expense", 5),
    ];

    let input = BookToBookInput {
        parent_book_id: parent_book,
        parent_known_at: 15,
        layered_book_id: tax_book,
        layered_kind: BookKind::AdjustmentLayer {
            parent_book_id: parent_book,
            parent_known_at: 15,
        },
        layered_known_at: 19,
        accounts,
        units: vec![1],
        parent_balances: vec![
            bal(1000, 1, 1_000, 0),
            bal(1600, 1, 0, 100),
            bal(3000, 1, 0, 1_060),
            bal(5100, 1, 60, 0),
            bal(5200, 1, 100, 0),
        ],
        // Tax adjustments:
        // 1. 50% of Meals (30) disallowed permanently -> Cr 5100 (30), Dr 3000 (30)
        // 2. Bonus MACRS depreciation (+80) -> Dr 5200 (80), Cr 1600 (80)
        layered_balances: vec![
            bal(1000, 1, 1_000, 0),
            bal(1600, 1, 0, 180),
            bal(3000, 1, 0, 1_030),
            bal(5100, 1, 30, 0),
            bal(5200, 1, 180, 0),
        ],
        adjustments: vec![
            AdjustmentLayerLeg {
                entry_id: 1,
                rule_version_oid: meals_rule,
                reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                account_id: 3000,
                unit_id: 1,
                debits: 30,
                credits: 0,
            },
            AdjustmentLayerLeg {
                entry_id: 1,
                rule_version_oid: meals_rule,
                reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                account_id: 5100,
                unit_id: 1,
                debits: 0,
                credits: 30,
            },
            AdjustmentLayerLeg {
                entry_id: 2,
                rule_version_oid: depreciation_rule,
                reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                account_id: 5200,
                unit_id: 1,
                debits: 80,
                credits: 0,
            },
            AdjustmentLayerLeg {
                entry_id: 2,
                rule_version_oid: depreciation_rule,
                reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                account_id: 1600,
                unit_id: 1,
                debits: 0,
                credits: 80,
            },
        ],
    };

    let bridge = reconcile_book_to_book(&input).expect("bridge reconciles");
    assert_eq!(bridge.rows.len(), 5);
    let meals_row = bridge
        .rows
        .iter()
        .find(|r| r.account_code == "5100")
        .unwrap();
    assert_eq!(meals_row.parent_net, 60);
    assert_eq!(meals_row.adjustments_net, -30);
    assert_eq!(meals_row.layered_net, 30);
    assert_eq!(meals_row.explanations.len(), 1);
    assert!(meals_row.explanations[0].reason_code.is_permanent());

    let encoded = bridge.canonical_bytes().unwrap();
    let decoded = BookToBookBridge::decode(&encoded).unwrap();
    assert_eq!(bridge, decoded);
    assert_eq!(bridge.digest().unwrap(), decoded.digest().unwrap());
}

#[test]
fn unmatched_intercompany_pair_and_unexplained_bridge_or_restated_parent_are_refused() {
    let parent = Id128([0x01; 16]);
    let sub = Id128([0x02; 16]);
    let members = vec![
        EntityMemberInput {
            entity_id: parent,
            book_id: Id128([0x0a; 16]),
            known_at: 10,
            balances: vec![bal(1300, 1, 200, 0), bal(3000, 1, 0, 200)],
        },
        EntityMemberInput {
            entity_id: sub,
            book_id: Id128([0x0b; 16]),
            known_at: 10,
            balances: vec![bal(1000, 1, 140, 0), bal(2300, 1, 0, 140)],
        },
    ];

    // 1. Unmatched intercompany pair without difference account -> refused naming pair and residual 60.
    let unmatched = match_intercompany_pairs(
        &members,
        &[IntercompanyPairSpec {
            pair_code: "IC-AR-AP".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: parent,
            account_a: 1300,
            entity_b: sub,
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        }],
        &[1],
    )
    .unwrap_err();
    assert!(matches!(
        unmatched,
        ConcordatError::UnmatchedIntercompanyPair {
            ref pair_code,
            residual: 60,
            ..
        } if pair_code == "IC-AR-AP"
    ));

    // 2. Difference exceeds max_fx_residual -> refused even when difference_account is supplied.
    let over_bound = match_intercompany_pairs(
        &members,
        &[IntercompanyPairSpec {
            pair_code: "IC-AR-AP".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: parent,
            account_a: 1300,
            entity_b: sub,
            account_b: 2300,
            difference_account: Some(5400),
            max_fx_residual: 10,
        }],
        &[1],
    )
    .unwrap_err();
    assert!(matches!(
        over_bound,
        ConcordatError::UnmatchedIntercompanyPair { residual: 60, .. }
    ));

    // 3. Parent restatement invalidates AdjustmentLayer until propagated.
    let bridge_input = BookToBookInput {
        parent_book_id: parent,
        parent_known_at: 25, // Parent restated at seq 25!
        layered_book_id: sub,
        layered_kind: BookKind::AdjustmentLayer {
            parent_book_id: parent,
            parent_known_at: 15, // Layer still anchored to seq 15
        },
        layered_known_at: 19,
        accounts: vec![account(1000, "1000", "Cash", 1)],
        units: vec![1],
        parent_balances: vec![bal(1000, 1, 100, 0)],
        layered_balances: vec![bal(1000, 1, 100, 0)],
        adjustments: vec![],
    };
    assert!(matches!(
        reconcile_book_to_book(&bridge_input),
        Err(ConcordatError::ParentBookRestated {
            layer_parent_known_at: 15,
            current_parent_known_at: 25,
            ..
        })
    ));

    // 4. Unexplained difference between parent and layered book -> refused with exact residual.
    let mut unexplained = bridge_input;
    unexplained.parent_known_at = 15;
    unexplained.layered_balances = vec![bal(1000, 1, 175, 0)];
    assert!(matches!(
        reconcile_book_to_book(&unexplained),
        Err(ConcordatError::UnexplainedBookDifference {
            ref account_code,
            residual: 75,
            ..
        }) if account_code == "1000"
    ));
}

#[test]
fn schedule_m1_fixture_reconciles_parent_and_tax_layer() {
    let gaap_book = Id128([0x41; 16]);
    let tax_book = Id128([0x42; 16]);
    let meals_rule = Oid([0x51; 32]);
    let macrs_rule = Oid([0x52; 32]);
    let accounts = vec![
        account(1000, "1000", "Cash", 1),
        account(1600, "1600", "Accumulated Depreciation", 1),
        account(3000, "3000", "Retained Earnings", 3),
        account(5100, "5100", "Meals and Entertainment", 5),
        account(5200, "5200", "Depreciation Expense", 5),
    ];

    let input = BookToBookInput {
        parent_book_id: gaap_book,
        parent_known_at: 20,
        layered_book_id: tax_book,
        layered_kind: BookKind::AdjustmentLayer {
            parent_book_id: gaap_book,
            parent_known_at: 20,
        },
        layered_known_at: 24,
        accounts,
        units: vec![1],
        parent_balances: vec![
            bal(1000, 1, 5_000, 0),
            bal(1600, 1, 0, 400),
            bal(3000, 1, 0, 5_400),
            bal(5100, 1, 200, 0),
            bal(5200, 1, 600, 0),
        ],
        // Schedule M-1 tax layer:
        // - 50% Meals permanent disallowance: Cr 5100 (100), Dr 3000 (100)
        // - Accelerated MACRS depreciation temporary excess: Dr 5200 (250), Cr 1600 (250)
        layered_balances: vec![
            bal(1000, 1, 5_000, 0),
            bal(1600, 1, 0, 650),
            bal(3000, 1, 0, 5_300),
            bal(5100, 1, 100, 0),
            bal(5200, 1, 850, 0),
        ],
        adjustments: vec![
            AdjustmentLayerLeg {
                entry_id: 10,
                rule_version_oid: meals_rule,
                reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                account_id: 3000,
                unit_id: 1,
                debits: 100,
                credits: 0,
            },
            AdjustmentLayerLeg {
                entry_id: 10,
                rule_version_oid: meals_rule,
                reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                account_id: 5100,
                unit_id: 1,
                debits: 0,
                credits: 100,
            },
            AdjustmentLayerLeg {
                entry_id: 11,
                rule_version_oid: macrs_rule,
                reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                account_id: 5200,
                unit_id: 1,
                debits: 250,
                credits: 0,
            },
            AdjustmentLayerLeg {
                entry_id: 11,
                rule_version_oid: macrs_rule,
                reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                account_id: 1600,
                unit_id: 1,
                debits: 0,
                credits: 250,
            },
        ],
    };

    let bridge = reconcile_book_to_book(&input).expect("Schedule M-1 bridge reconciles");
    assert_eq!(bridge.rows.len(), 5);
    for row in &bridge.rows {
        assert_eq!(
            row.parent_net + row.adjustments_net,
            row.layered_net,
            "every Schedule M-1 account row must tie exactly: {row:?}"
        );
    }
    let meals = bridge
        .rows
        .iter()
        .find(|r| r.account_code == "5100")
        .unwrap();
    assert_eq!(meals.adjustments_net, -100);
    assert!(meals.explanations[0].reason_code.is_permanent());
    let depr = bridge
        .rows
        .iter()
        .find(|r| r.account_code == "5200")
        .unwrap();
    assert_eq!(depr.adjustments_net, 250);
    assert!(!depr.explanations[0].reason_code.is_permanent());

    let bytes = bridge.canonical_bytes().unwrap();
    let decoded = BookToBookBridge::decode(&bytes).unwrap();
    assert_eq!(decoded, bridge);
    assert_eq!(decoded.digest().unwrap(), bridge.digest().unwrap());
}

#[test]
fn planted_uncoded_difference_and_parent_restatement_are_refused() {
    let gaap_book = Id128([0x43; 16]);
    let tax_book = Id128([0x44; 16]);
    let base = BookToBookInput {
        parent_book_id: gaap_book,
        parent_known_at: 30,
        layered_book_id: tax_book,
        layered_kind: BookKind::AdjustmentLayer {
            parent_book_id: gaap_book,
            parent_known_at: 30,
        },
        layered_known_at: 32,
        accounts: vec![account(5100, "5100", "Meals and Entertainment", 5)],
        units: vec![1],
        parent_balances: vec![bal(5100, 1, 200, 0)],
        layered_balances: vec![bal(5100, 1, 150, 0)],
        adjustments: vec![], // Uncoded difference of -50 with no M-1/M-3 leg
    };
    assert!(matches!(
        reconcile_book_to_book(&base),
        Err(ConcordatError::UnexplainedBookDifference {
            ref account_code,
            residual: -50,
            ..
        }) if account_code == "5100"
    ));

    let mut restated = base;
    restated.parent_known_at = 35; // Parent restated after layer anchor 30
    restated.layered_balances = vec![bal(5100, 1, 200, 0)];
    assert!(matches!(
        reconcile_book_to_book(&restated),
        Err(ConcordatError::ParentBookRestated {
            layer_parent_known_at: 30,
            current_parent_known_at: 35,
            ..
        })
    ));
}

#[test]
fn book_to_book_bridge_decode_refuses_corrupt_totals_and_non_canonical_order() {
    let valid = BookToBookBridge {
        parent_book_id: Id128([0x61; 16]),
        parent_known_at: 10,
        layered_book_id: Id128([0x62; 16]),
        layered_known_at: 12,
        rows: vec![
            BookToBookBridgeRow {
                account_id: 5100,
                account_code: "5100".into(),
                unit_id: 1,
                parent_net: 200,
                adjustments_net: -50,
                layered_net: 150,
                explanations: vec![BridgeExplanation {
                    entry_id: 1,
                    rule_version_oid: Oid([0x11; 32]),
                    reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                    net_delta: -50,
                }],
            },
            BookToBookBridgeRow {
                account_id: 5200,
                account_code: "5200".into(),
                unit_id: 1,
                parent_net: 100,
                adjustments_net: 50,
                layered_net: 150,
                explanations: vec![BridgeExplanation {
                    entry_id: 1,
                    rule_version_oid: Oid([0x11; 32]),
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    net_delta: 50,
                }],
            },
        ],
    };
    assert_eq!(
        BookToBookBridge::decode(&valid.canonical_bytes().unwrap()).unwrap(),
        valid
    );

    let mut cases = Vec::new();
    let mut b = valid.clone();
    b.layered_book_id = b.parent_book_id;
    cases.push(("same parent and layered book", b));

    let mut b = valid.clone();
    b.rows[0].layered_net = 151;
    cases.push(("broken parent + adj = layered", b));

    let mut b = valid.clone();
    b.rows[0].explanations[0].net_delta = -49;
    cases.push(("broken explanation sum", b));

    let mut b = valid.clone();
    b.rows[0].explanations[0].net_delta = 0;
    b.rows[0].adjustments_net = 0;
    b.rows[0].layered_net = 200;
    cases.push(("zero net_delta explanation", b));

    let mut b = valid.clone();
    b.rows.reverse();
    cases.push(("unsorted rows", b));

    let mut b = valid;
    b.rows[1].account_id = 5100;
    b.rows[1].account_code = "5101".into();
    cases.push(("duplicate (account_id, unit_id)", b));

    for (name, mutated) in cases {
        let bytes = mutated.canonical_bytes().unwrap();
        assert!(
            BookToBookBridge::decode(&bytes).is_err(),
            "BookToBookBridge::decode must refuse {name}"
        );
    }
}

#[test]
fn offsetting_subsidiary_capital_accounts_still_eliminate_to_zero() {
    let (p, s) = (Id128([0x71; 16]), Id128([0x72; 16]));
    let mut chart = consolidation_chart();
    chart.push(account(3105, "3105", "Subsidiary Treasury Stock", 3));
    let member = |entity_id, balances| EntityMemberInput {
        entity_id,
        book_id: Id128([0x70; 16]),
        known_at: 5,
        balances,
    };
    // Subsidiary has 500 Cr Common Stock (3100) and 500 Dr Treasury Stock (3105):
    // net capital is 0 (so parent carries 0 investment), yet both capital accounts
    // are non-zero and must still eliminate to zero on the consolidated balance sheet.
    let members = vec![
        member(p, vec![bal(1000, 1, 1_000, 0), bal(3000, 1, 0, 1_000)]),
        member(s, vec![bal(3100, 1, 0, 500), bal(3105, 1, 500, 0)]),
    ];
    let input = ConsolidationInput {
        consolidation_book_id: Id128([0x73; 16]),
        branch_id: Id128::TRUNK,
        known_at: 5,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: chart,
        units: vec![1],
        members: members.clone(),
        intercompany_pairs: vec![],
        intercompany_accounts: vec![],
        ownership: vec![OwnershipSpec {
            parent_entity: p,
            subsidiary_entity: s,
            ownership_bps: 8_000,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3100, 3105],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        }],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members,
        },
    };
    let run = consolidate(&input).expect("offsetting capital accounts consolidate");
    let eq_elim = run
        .eliminations
        .iter()
        .find(|e| e.code == format!("ELIM-EQ-{}-U1", s.to_hex()))
        .expect("must emit balanced ELIM-EQ even when subsidiary capital nets to zero");
    assert!(eq_elim.is_balanced());
    assert_eq!(
        eq_elim
            .legs
            .iter()
            .map(|l| (l.account_id, l.debits, l.credits))
            .collect::<Vec<_>>(),
        vec![(3100, 500, 0), (3105, 0, 500)]
    );
    let totals = totals_with(&input.members, &run.eliminations).unwrap();
    for acct in [3100_u128, 3105_u128] {
        let (d, c) = totals.get(&(acct, 1)).copied().unwrap_or((0, 0));
        assert_eq!(d, c, "subsidiary capital account {acct} must net to zero");
    }
    assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        run.equity_reconciliations[0].consolidated_total_equity,
        1_000
    );
}

#[test]
fn consolidate_refuses_malformed_ownership_and_pair_account_configurations() {
    let base = tiered_input();
    assert!(consolidate(&base).is_ok());

    // 1. Duplicate account in subsidiary_equity_account_ids
    let mut dup_eq = base.clone();
    dup_eq.ownership[0].subsidiary_equity_account_ids = vec![3100, 3100];
    assert!(matches!(
        consolidate(&dup_eq),
        Err(ConcordatError::Input(ref m)) if m.contains("duplicate subsidiary equity account")
    ));

    // 2. Non-Equity account in subsidiary_equity_account_ids
    let mut non_eq = base.clone();
    non_eq.ownership[0].subsidiary_equity_account_ids = vec![1000];
    assert!(matches!(
        consolidate(&non_eq),
        Err(ConcordatError::Input(ref m)) if m.contains("must be an Equity account")
    ));

    // 3. Non-Asset investment account
    let mut non_asset_inv = base.clone();
    non_asset_inv.ownership[0].investment_account_id = 3000;
    assert!(matches!(
        consolidate(&non_asset_inv),
        Err(ConcordatError::Input(ref m)) if m.contains("must be an Asset account")
    ));

    // 4. nci_equity_account_id colliding with subsidiary_equity_account_ids
    let mut nci_overlap = base.clone();
    nci_overlap.ownership[0].nci_equity_account_id = Some(3100);
    assert!(matches!(
        consolidate(&nci_overlap),
        Err(ConcordatError::Input(ref m)) if m.contains("subsidiary_equity_account_ids")
    ));

    // 5. Unknown nci_equity_account_id caught upfront even when NCI share is 0
    let mut unknown_nci = base.clone();
    unknown_nci.ownership[0].nci_equity_account_id = Some(9999);
    assert!(matches!(
        consolidate(&unknown_nci),
        Err(ConcordatError::Input(ref m)) if m.contains("is unknown")
    ));

    // 6. Non-earnings nci_income_account_id
    let mut bad_nci_inc = base.clone();
    bad_nci_inc.ownership[0].nci_income_account_id = Some(1000);
    assert!(matches!(
        consolidate(&bad_nci_inc),
        Err(ConcordatError::Input(ref m)) if m.contains("must be a Revenue or Expense account")
    ));

    // 7. Investment account overlapping intercompany_accounts
    let mut inv_ic = base.clone();
    inv_ic.intercompany_accounts = vec![1500];
    assert!(matches!(
        consolidate(&inv_ic),
        Err(ConcordatError::Input(ref m)) if m.contains("cannot also be an intercompany account")
    ));

    // 8. Pair kind mismatched with account types (Balance Sheet accounts in ReciprocalRevenueExpense)
    let mut bad_pair_kind = base.clone();
    bad_pair_kind.intercompany_pairs = vec![IntercompanyPairSpec {
        pair_code: "IC-BAD-KIND".into(),
        kind: IntercompanyPairKind::ReciprocalRevenueExpense,
        entity_a: Id128([1; 16]),
        account_a: 1300,
        entity_b: Id128([9; 16]),
        account_b: 2300,
        difference_account: None,
        max_fx_residual: 0,
    }];
    assert!(matches!(
        consolidate(&bad_pair_kind),
        Err(ConcordatError::Input(ref m)) if m.contains("do not match")
    ));

    // 9. Difference account equal to account_a
    let mut bad_diff = base;
    bad_diff.intercompany_pairs = vec![IntercompanyPairSpec {
        pair_code: "IC-BAD-DIFF".into(),
        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
        entity_a: Id128([1; 16]),
        account_a: 1300,
        entity_b: Id128([9; 16]),
        account_b: 2300,
        difference_account: Some(1300),
        max_fx_residual: 5,
    }];
    assert!(matches!(
        consolidate(&bad_diff),
        Err(ConcordatError::Input(ref m)) if m.contains("cannot equal account_a or account_b")
    ));
}

#[test]
#[allow(clippy::arithmetic_side_effects)]
fn multi_seed_tiered_consolidation_differential_preserves_equity_conservation_and_determinism() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let laws = [
        RoundingLaw::HalfEven,
        RoundingLaw::HalfUp,
        RoundingLaw::Floor,
        RoundingLaw::Ceiling,
    ];
    let mut chart = consolidation_chart();
    chart.push(account(3300, "3300", "Retained Earnings", 3));
    let (p, s, t) = (Id128([0x11; 16]), Id128([0x22; 16]), Id128([0x33; 16]));

    for seed in 0..16_usize {
        let p_bps = match seed % 4 {
            0 => 10_000_u16,
            _ => ((next_u64() % 4_900) as u16) + 5_001,
        };
        let s_bps = match (seed / 4) % 4 {
            0 => 10_000_u16,
            _ => ((next_u64() % 4_900) as u16) + 5_001,
        };
        let p_law = laws[seed % laws.len()];
        let s_law = laws[(seed / 2) % laws.len()];

        let s_cap = i128::from((next_u64() % 50_000) + 10_000);
        let t_cap = i128::from((next_u64() % 30_000) + 5_000);
        let p_inv = round_bps_share(s_cap, p_bps, p_law).unwrap();
        let s_inv = round_bps_share(t_cap, s_bps, s_law).unwrap();
        let p_cap = p_inv + 20_000 + i128::from(next_u64() % 10_000);

        let s_res = i128::from(next_u64() % 4_000) - 1_500;
        let t_res = i128::from(next_u64() % 4_000) - 1_500;
        let s_rev = i128::from(next_u64() % 8_000);
        let s_exp = i128::from(next_u64() % 8_000);
        let t_rev = i128::from(next_u64() % 8_000);
        let t_exp = i128::from(next_u64() % 8_000);
        let ic_bal = i128::from(next_u64() % 500);
        let ic_fee = i128::from(next_u64() % 500);

        // Construct balanced stock trial balances for P, S, and T.
        let p_cash = p_cap - p_inv - ic_bal + ic_fee;
        let s_cash = s_cap + s_res + s_rev - s_exp - s_inv + ic_bal - ic_fee;
        let t_cash = t_cap + t_res + t_rev - t_exp;
        let mut s_bals = vec![
            bal(1000, 1, s_cash.max(0), (-s_cash).max(0)),
            bal(1500, 1, s_inv, 0),
            bal(2300, 1, 0, ic_bal),
            bal(3100, 1, 0, s_cap),
            bal(3300, 1, (-s_res).max(0), s_res.max(0)),
            bal(4000, 1, 0, s_rev),
            bal(5000, 1, s_exp, 0),
            bal(5300, 1, ic_fee, 0),
        ];
        s_bals.retain(|b| b.debits != 0 || b.credits != 0);
        let mut t_bals = vec![
            bal(1000, 1, t_cash.max(0), (-t_cash).max(0)),
            bal(3100, 1, 0, t_cap),
            bal(3300, 1, (-t_res).max(0), t_res.max(0)),
            bal(4000, 1, 0, t_rev),
            bal(5000, 1, t_exp, 0),
        ];
        t_bals.retain(|b| b.debits != 0 || b.credits != 0);
        let mut p_bals = vec![
            bal(1000, 1, p_cash.max(0), (-p_cash).max(0)),
            bal(1300, 1, ic_bal, 0),
            bal(1500, 1, p_inv, 0),
            bal(3000, 1, 0, p_cap),
            bal(4300, 1, 0, ic_fee),
        ];
        p_bals.retain(|b| b.debits != 0 || b.credits != 0);

        let members = vec![
            EntityMemberInput {
                entity_id: p,
                book_id: Id128([0x41; 16]),
                known_at: 20,
                balances: p_bals,
            },
            EntityMemberInput {
                entity_id: s,
                book_id: Id128([0x41; 16]),
                known_at: 20,
                balances: s_bals,
            },
            EntityMemberInput {
                entity_id: t,
                book_id: Id128([0x41; 16]),
                known_at: 20,
                balances: t_bals,
            },
        ];
        let input = ConsolidationInput {
            consolidation_book_id: Id128([0x42; 16]),
            branch_id: Id128::TRUNK,
            known_at: 20,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: chart.clone(),
            units: vec![1],
            members: members.clone(),
            intercompany_pairs: vec![],
            intercompany_accounts: vec![1300, 2300, 4300, 5300],
            ownership: vec![
                OwnershipSpec {
                    parent_entity: s,
                    subsidiary_entity: t,
                    ownership_bps: s_bps,
                    investment_account_id: 1500,
                    subsidiary_equity_account_ids: vec![3100],
                    nci_equity_account_id: Some(3200),
                    nci_income_account_id: Some(5900),
                    rounding_law: s_law,
                    acquisition_allocation: None,
                },
                OwnershipSpec {
                    parent_entity: p,
                    subsidiary_entity: s,
                    ownership_bps: p_bps,
                    investment_account_id: 1500,
                    subsidiary_equity_account_ids: vec![3100],
                    nci_equity_account_id: Some(3200),
                    nci_income_account_id: Some(5900),
                    rounding_law: p_law,
                    acquisition_allocation: None,
                },
            ],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members,
            },
        };

        let run = consolidate(&input).expect("multi-seed consolidation must succeed");
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        assert!(
            run.income_eliminations
                .iter()
                .all(EliminationEntry::is_balanced)
        );
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);

        // Independent oracle check of tiered NCI equity and consolidated total equity.
        let t_earn = t_rev - t_exp;
        let s_own_earn = s_rev - s_exp - ic_fee;
        let t_ctrl_res = round_bps_share(t_res, s_bps, s_law).unwrap();
        let t_nci_res = t_res - t_ctrl_res;
        let t_ctrl_earn = round_bps_share(t_earn, s_bps, s_law).unwrap();
        let t_nci_earn = t_earn - t_ctrl_earn;
        let s_comb_res = s_res + t_ctrl_res;
        let s_comb_earn = s_own_earn + t_ctrl_earn;
        let s_ctrl_res = round_bps_share(s_comb_res, p_bps, p_law).unwrap();
        let s_nci_res = s_comb_res - s_ctrl_res;
        let s_ctrl_earn = round_bps_share(s_comb_earn, p_bps, p_law).unwrap();
        let s_nci_earn = s_comb_earn - s_ctrl_earn;
        let expected_nci =
            (t_cap - s_inv) + (s_cap - p_inv) + t_nci_res + s_nci_res + t_nci_earn + s_nci_earn;
        let expected_total_eq = p_cap
            + (s_cap - p_inv)
            + (t_cap - s_inv)
            + s_res
            + t_res
            + (s_rev - s_exp)
            + (t_rev - t_exp);
        let eq = &run.equity_reconciliations[0];
        assert_eq!(
            eq.non_controlling_interest_equity, expected_nci,
            "seed {seed}: NCI mismatch"
        );
        assert_eq!(
            eq.consolidated_total_equity, expected_total_eq,
            "seed {seed}: total equity mismatch"
        );
        assert_eq!(
            eq.controlling_interest_equity + eq.non_controlling_interest_equity,
            eq.consolidated_total_equity
        );

        // Permutation invariance across member, ownership, and balance orderings.
        let mut permuted = input;
        permuted.members.reverse();
        permuted.ownership.reverse();
        permuted.income.members.reverse();
        for m in &mut permuted.members {
            m.balances.reverse();
        }
        assert_eq!(
            run.canonical_bytes().unwrap(),
            consolidate(&permuted).unwrap().canonical_bytes().unwrap(),
            "seed {seed}: canonical bytes drifted under permutation"
        );
    }
}

#[test]
fn reversing_leg_i128_min_and_pair_difference_group_overlap_return_errors() {
    let mut legs = Vec::new();
    assert!(matches!(
        push_reversing_leg(&mut legs, Id128([1; 16]), 1000, 1, i128::MIN),
        Err(ConcordatError::Overflow(_))
    ));

    let parent = Id128([1; 16]);
    let sub = Id128([2; 16]);
    let chart = consolidation_chart();
    let members = vec![
        EntityMemberInput {
            entity_id: parent,
            book_id: Id128([10; 16]),
            known_at: 1,
            balances: vec![],
        },
        EntityMemberInput {
            entity_id: sub,
            book_id: Id128([20; 16]),
            known_at: 1,
            balances: vec![],
        },
    ];
    let input = ConsolidationInput {
        consolidation_book_id: Id128([99; 16]),
        branch_id: Id128::TRUNK,
        known_at: 1,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: chart,
        units: vec![1],
        members: members.clone(),
        intercompany_pairs: vec![IntercompanyPairSpec {
            pair_code: "IC-1".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: parent,
            account_a: 1300,
            entity_b: sub,
            account_b: 2300,
            difference_account: Some(5400),
            max_fx_residual: 100,
        }],
        intercompany_accounts: vec![5400],
        ownership: vec![],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members,
        },
    };
    let err = consolidate(&input).unwrap_err();
    assert!(
        err.to_string()
            .contains("both a group account and a declared pair's account"),
        "unexpected error: {err}"
    );
}

#[test]
fn duplicate_intercompany_pair_endpoint_is_refused_and_wide_bridge_deltas_cancel() {
    // Two pairs claiming the same (parent, 1300) endpoint must never double-eliminate
    // or mask an unmatched balance on a third entity (FA-INV-13).
    let parent = Id128([1; 16]);
    let sub1 = Id128([2; 16]);
    let sub2 = Id128([3; 16]);
    let sub3 = Id128([4; 16]);
    let members = vec![
        EntityMemberInput {
            entity_id: parent,
            book_id: Id128([11; 16]),
            known_at: 1,
            balances: vec![AccountBalance {
                account_id: 1300,
                unit_id: 1,
                debits: 100,
                credits: 0,
            }],
        },
        EntityMemberInput {
            entity_id: sub1,
            book_id: Id128([12; 16]),
            known_at: 1,
            balances: vec![AccountBalance {
                account_id: 2300,
                unit_id: 1,
                debits: 0,
                credits: 100,
            }],
        },
        EntityMemberInput {
            entity_id: sub2,
            book_id: Id128([13; 16]),
            known_at: 1,
            balances: vec![AccountBalance {
                account_id: 2300,
                unit_id: 1,
                debits: 0,
                credits: 100,
            }],
        },
        EntityMemberInput {
            entity_id: sub3,
            book_id: Id128([14; 16]),
            known_at: 1,
            balances: vec![AccountBalance {
                account_id: 1300,
                unit_id: 1,
                debits: 100,
                credits: 0,
            }],
        },
    ];
    let pairs = vec![
        IntercompanyPairSpec {
            pair_code: "IC-1".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: parent,
            account_a: 1300,
            entity_b: sub1,
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        },
        IntercompanyPairSpec {
            pair_code: "IC-2".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: parent,
            account_a: 1300,
            entity_b: sub2,
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        },
    ];
    let err = match_intercompany_pairs(&members, &pairs, &[1]).unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("is assigned to both pair `IC-1` and `IC-2`")
            && err_msg
                .contains("each entity/account endpoint may belong to only one aggregate pair"),
        "unexpected error: {err_msg}"
    );

    // Wide cancelling explanations [i128::MAX, i128::MAX, -i128::MAX] must round-trip.
    let bridge = BookToBookBridge {
        parent_book_id: Id128([1; 16]),
        parent_known_at: 1,
        layered_book_id: Id128([2; 16]),
        layered_known_at: 2,
        rows: vec![BookToBookBridgeRow {
            account_id: 1000,
            account_code: "1000".into(),
            unit_id: 1,
            parent_net: 0,
            adjustments_net: i128::MAX,
            layered_net: i128::MAX,
            explanations: vec![
                BridgeExplanation {
                    entry_id: 1,
                    rule_version_oid: Oid([1; 32]),
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    net_delta: i128::MAX,
                },
                BridgeExplanation {
                    entry_id: 2,
                    rule_version_oid: Oid([1; 32]),
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    net_delta: i128::MAX,
                },
                BridgeExplanation {
                    entry_id: 3,
                    rule_version_oid: Oid([1; 32]),
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    net_delta: -i128::MAX,
                },
            ],
        }],
    };
    let encoded = bridge.canonical_bytes().unwrap();
    assert_eq!(BookToBookBridge::decode(&encoded).unwrap(), bridge);
}

/// Unit proof for `fa-consolidation-acquisition-allocation-7jbc`:
/// 1. No-goodwill purchase price mismatch (ConocoPhillips 8-K scale: consideration
///    16,558M vs historical capital 8,088M, goodwill 0, identifiable fair-value
///    step-up + DTL + pre-acq RE reconciling exact 8,470M excess).
/// 2. Goodwill acquisition (Occidental scale: goodwill 5,885M + identifiable net-asset
///    step-up reconciling consideration).
/// 3. Planted negative controls: unbound/missing allocation refuses InvestmentEquityMismatch,
///    unbalanced allocation (1-cent defect), zero evidence OID, and stale historical equity
///    all refuse cleanly.
#[test]
fn acquisition_date_allocations_reconcile_no_goodwill_and_goodwill_and_refuse_tamper() {
    let p = Id128([0xaa; 16]);
    let s = Id128([0xbb; 16]);
    let mut chart = consolidation_chart();
    chart.push(account(1600, "1600", "PP&E", 1));
    chart.push(account(1700, "1700", "Goodwill", 1));
    chart.push(account(2400, "2400", "Deferred Tax Liability", 2));
    chart.push(account(3300, "3300", "Retained Earnings", 3));

    // 1. ConocoPhillips-style no-goodwill purchase price mismatch:
    // Parent invested 16_558_00 (100% of sub); Sub has contributed capital 8_088_00
    // and pre-acquisition retained earnings 1_500_00, plus PP&E 9_588_00.
    // Excess over contributed capital = 8_470_00 = Dr PP&E step-up 9_000_00
    // + Cr DTL 2_030_00 + Dr pre-acq RE 1_500_00 + Dr Goodwill 0.
    let member = |entity_id: Id128, balances: Vec<AccountBalance>| EntityMemberInput {
        entity_id,
        book_id: entity_id,
        known_at: 10,
        balances,
    };
    let parent_member = member(
        p,
        vec![
            bal(1000, 1, 344_200, 0),
            bal(1500, 1, 1_655_800, 0),
            bal(3000, 1, 0, 2_000_000),
        ],
    );
    let sub_member = member(
        s,
        vec![
            bal(1600, 1, 958_800, 0),
            bal(3100, 1, 0, 808_800),
            bal(3300, 1, 0, 150_000),
        ],
    );
    let base_input = |alloc: Option<AcquisitionAllocationSpec>| ConsolidationInput {
        consolidation_book_id: Id128([0x77; 16]),
        branch_id: Id128::TRUNK,
        known_at: 10,
        period: "FY2026-P03".into(),
        effective_through: DateDay(90),
        accounts: chart.clone(),
        units: vec![1],
        members: vec![parent_member.clone(), sub_member.clone()],
        intercompany_pairs: vec![],
        intercompany_accounts: vec![],
        ownership: vec![OwnershipSpec {
            parent_entity: p,
            subsidiary_entity: s,
            ownership_bps: 10_000,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3100],
            nci_equity_account_id: None,
            nci_income_account_id: None,
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: alloc,
        }],
        income: IncomeInput {
            periods: vec!["FY2026-P03".into()],
            effective_from: DateDay(60),
            members: vec![member(p, vec![]), member(s, vec![])],
        },
    };

    // Without an allocation, mismatch refuses InvestmentEquityMismatch.
    assert!(matches!(
        consolidate(&base_input(None)),
        Err(ConcordatError::InvestmentEquityMismatch { .. })
    ));

    let no_goodwill = AcquisitionAllocationSpec {
        unit_id: 1,
        consideration_mantissa: 1_655_800,
        historical_equity_mantissa: 808_800,
        goodwill_account_id: None,
        goodwill_mantissa: 0,
        components: vec![
            AcquisitionAllocationComponent {
                entity_id: s,
                account_id: 1600,
                side: 0,
                mantissa: 900_000,
                label: "PP&E fair-value step-up".into(),
            },
            AcquisitionAllocationComponent {
                entity_id: s,
                account_id: 2400,
                side: 1,
                mantissa: 203_000,
                label: "Deferred tax liability on step-up".into(),
            },
            AcquisitionAllocationComponent {
                entity_id: s,
                account_id: 3300,
                side: 0,
                mantissa: 150_000,
                label: "Eliminate pre-acquisition retained earnings".into(),
            },
        ],
        evidence_oid: Oid([0x42; 32]),
    };
    let run = consolidate(&base_input(Some(no_goodwill.clone())))
        .expect("no-goodwill allocation reconciles");
    assert_eq!(run.equity_reconciliations.len(), 1);
    assert_eq!(
        run.equity_reconciliations[0].consolidated_total_equity,
        2_000_000
    );
    // Consolidated Assets = Cash 3_442_00 + PP&E (9_588_00 + 9_000_00) = 22_030_00;
    // Consolidated Liabilities = DTL 2_030_00; Consolidated Equity = 20_000_00.
    let bs_val = |code: &str| {
        run.balance_sheet
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    assert_eq!(bs_val("assets"), 2_203_000);
    assert_eq!(bs_val("liabilities"), 203_000);
    assert_eq!(bs_val("total_equity"), 2_000_000);

    // Component permutation invariance (canonical leg ordering -> identical bytes).
    let mut permuted = no_goodwill.clone();
    permuted.components.reverse();
    assert_eq!(
        consolidate(&base_input(Some(permuted)))
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        run.canonical_bytes().unwrap()
    );

    // 2. Occidental-style positive goodwill allocation (5_885_00 goodwill + 2_585_00 net components).
    let with_goodwill = AcquisitionAllocationSpec {
        unit_id: 1,
        consideration_mantissa: 1_655_800,
        historical_equity_mantissa: 808_800,
        goodwill_account_id: Some(1700),
        goodwill_mantissa: 588_500,
        components: vec![
            AcquisitionAllocationComponent {
                entity_id: s,
                account_id: 1600,
                side: 0,
                mantissa: 108_500,
                label: "Identifiable PP&E step-up".into(),
            },
            AcquisitionAllocationComponent {
                entity_id: s,
                account_id: 3300,
                side: 0,
                mantissa: 150_000,
                label: "Pre-acquisition retained earnings".into(),
            },
        ],
        evidence_oid: Oid([0x43; 32]),
    };
    let gw_run =
        consolidate(&base_input(Some(with_goodwill.clone()))).expect("goodwill reconciles");
    let gw_bs = |code: &str| {
        gw_run
            .balance_sheet
            .lines
            .iter()
            .find(|l| l.code == code && l.unit_id == 1)
            .unwrap()
            .amounts[0]
    };
    // Assets = Cash 3_442_00 + PP&E 10_673_00 + Goodwill 5_885_00 = 20_000_00.
    assert_eq!(gw_bs("assets"), 2_000_000);
    assert_eq!(gw_bs("liabilities"), 0);
    assert_eq!(gw_bs("total_equity"), 2_000_000);

    // 3. Planted negative controls: 1-cent imbalance, zero evidence OID, stale equity.
    let mut bad_balance = with_goodwill.clone();
    bad_balance.goodwill_mantissa += 1;
    assert!(consolidate(&base_input(Some(bad_balance))).is_err());

    let mut bad_ev = with_goodwill.clone();
    bad_ev.evidence_oid = Oid([0; 32]);
    assert!(consolidate(&base_input(Some(bad_ev))).is_err());

    let mut stale_eq = with_goodwill;
    stale_eq.historical_equity_mantissa -= 1;
    assert!(consolidate(&base_input(Some(stale_eq))).is_err());
}
