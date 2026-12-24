//! Differential campaign comparing production consolidation, non-controlling
//! interest, FX translation/CTA, and equity roll-forward against the
//! independent limb-arithmetic reference oracle in `fa-reference`
//! (plan §12.1, §12.3–§12.4, §16.2; bead `fa-r8zg.28`).
//!
//! Discrimination: `planted_nci_allocation_mutant_is_caught` mutates production
//! NCI attribution (both parent/NCI swap and unallocated subsidiary loss) and
//! proves the differential comparator detects every mutant and shrinks the
//! failing group to a minimal case with structured logs.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use fa::consolidation::multi_book::{
    AccountMapping, BookMemberInput, BookSnapshot, ChartMapping, CurrentRateMemberTranslation,
    EquityTranslationLayer, IncomeCloseState, MultiBookConsolidationInput,
    TranslatedConsolidationOptions, TranslationOpening, consolidate_multi_book_translated,
};
use fa_concordat::{
    AcquisitionAllocationComponent, AcquisitionAllocationSpec, ConsolidationInput,
    ConsolidationRun, EntityMemberInput, IncomeInput, IntercompanyPairKind, IntercompanyPairSpec,
    OwnershipSpec, consolidate,
};
use fa_journal::{FxRateDocument, FxRatePurpose, FxRateTerms};
use fa_model::{EntryClass, Id128, Oid};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::{RoundingLaw, UnitRegistry};
use fa_reference::consolidation::{
    AccountKind, OracleAccount, OracleAcquisitionComponent, OracleAcquisitionSpec, OracleBalance,
    OracleConsolidationInput, OracleConsolidationOutput, OracleEquityLayer,
    OracleForeignTranslation, OracleIntercompanyPair, OracleMember, OracleOwnershipLink,
    OraclePairKind, OracleRate, OracleTranslationOpening, RoundingLawId, consolidate_group,
    round_bps_share,
};
use fa_reference::equity::{
    EquityAccountKind, EquityComponent, OracleEquityAccount, OracleEquityBalance,
    OracleEquityMovement, OracleEquityMovementKind, OracleEquityRollForwardInput,
    evaluate_equity_roll_forward as oracle_equity_roll_forward,
};
use fa_statements::cash_flow::{
    EquityActivityKind, EquityMovement, EquityRollForwardInput,
    evaluate_equity_roll_forward as prod_equity_roll_forward,
};
use fa_statements::{Account, AccountBalance, Statement};
use fa_time::DateDay;

const USD_UNIT: u32 = 1;

fn id128(n: u128) -> Id128 {
    Id128(n.to_le_bytes())
}

fn date(year: i32, month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(year, month, day).unwrap()
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn to_prod_rounding(law: RoundingLawId) -> RoundingLaw {
    match law {
        RoundingLawId::HalfUp => RoundingLaw::HalfUp,
        RoundingLawId::HalfDown => RoundingLaw::HalfDown,
        RoundingLawId::HalfEven => RoundingLaw::HalfEven,
        RoundingLawId::HalfAwayFromZero => RoundingLaw::HalfAwayFromZero,
        RoundingLawId::HalfTowardZero => RoundingLaw::HalfTowardZero,
        RoundingLawId::Ceiling => RoundingLaw::Ceiling,
        RoundingLawId::Floor => RoundingLaw::Floor,
        RoundingLawId::TowardZero => RoundingLaw::TowardZero,
        RoundingLawId::AwayFromZero => RoundingLaw::AwayFromZero,
    }
}

const ALL_ROUNDING: [RoundingLawId; 9] = [
    RoundingLawId::HalfUp,
    RoundingLawId::HalfDown,
    RoundingLawId::HalfEven,
    RoundingLawId::HalfAwayFromZero,
    RoundingLawId::HalfTowardZero,
    RoundingLawId::Ceiling,
    RoundingLawId::Floor,
    RoundingLawId::TowardZero,
    RoundingLawId::AwayFromZero,
];

fn stmt_line(statement: &Statement, code: &str) -> i128 {
    statement
        .lines
        .iter()
        .find(|line| line.code == code)
        .expect("statement contains requested line")
        .amounts[0]
}

fn prod_acct(id: u128, code: &str, account_type: u8) -> Account {
    Account {
        id,
        code: code.into(),
        name: code.into(),
        account_type,
        is_leaf: true,
    }
}

fn ref_acct(id: u128, code: &str, kind: AccountKind) -> OracleAccount {
    OracleAccount {
        id,
        code: code.into(),
        kind,
    }
}

fn prod_bal(account_id: u128, unit_id: u32, debits: i128, credits: i128) -> AccountBalance {
    AccountBalance {
        account_id,
        unit_id,
        debits,
        credits,
    }
}

fn ref_bal(account_id: u128, debits: i128, credits: i128) -> OracleBalance {
    OracleBalance {
        account_id,
        debits,
        credits,
    }
}

/// Generated group topology for differential consolidation + shrinking.
#[derive(Clone, Debug)]
enum GroupTopology {
    /// Parent (1) -> Sub (2)
    SingleSub,
    /// Parent (1) -> Sub1 (2), Parent (1) -> Sub2 (3)
    TwoSiblingSubs,
    /// Parent (1) -> Mid (2) -> Sub (3)
    TwoTierChain,
}

#[derive(Clone, Debug)]
struct GeneratedSub {
    entity_id: u128,
    parent_id: u128,
    ownership_bps: u16,
    rounding: RoundingLawId,
    capital: i128,
    reserve: i128,
    revenue: i128,
    expense: i128,
    goodwill: i128,
    ppe_step_up: i128,
}

#[derive(Clone, Debug)]
struct GeneratedGroup {
    seed: u64,
    topology: GroupTopology,
    parent_capital: i128,
    parent_revenue: i128,
    parent_expense: i128,
    subs: Vec<GeneratedSub>,
    /// Optional IC AR/AP pair between Parent (1) and `subs[0]`, with optional FX difference.
    ic_ar_ap: Option<(i128, i128)>,
    /// Optional IC Rev/Exp pair between Parent (1) and `subs[0]`.
    ic_rev_exp: Option<i128>,
}

/// Optional planted mutant applied ONLY in `planted_nci_allocation_mutant_is_caught`
/// to prove the differential oracle catches NCI attribution bugs.
#[derive(Clone, Copy, Debug)]
enum NciMutant {
    None,
    /// Swap controlling and non-controlling equity and net income shares.
    SwapParentAndNci,
    /// Fail to allocate negative subsidiary earnings (losses) to NCI.
    DropLossAllocation,
}

#[derive(Clone, Debug)]
struct ComparisonSummary {
    seed: u64,
    group_shape: String,
    ownership_desc: String,
    lines: Vec<(&'static str, i128, i128)>,
    first_difference: Option<String>,
}

impl GeneratedGroup {
    fn generate(seed: u64) -> Self {
        let mut rng = seed ^ 0xA5A5_5A5A_1234_5678;
        let topo_pick = splitmix64(&mut rng) % 3;
        let topology = match topo_pick {
            0 => GroupTopology::SingleSub,
            1 => GroupTopology::TwoSiblingSubs,
            _ => GroupTopology::TwoTierChain,
        };

        let make_sub = |rng: &mut u64, entity_id: u128, parent_id: u128, force_loss: bool| {
            let bps_choices: [u16; 8] = [10_000, 8_000, 7_500, 6_667, 5_555, 9_001, 5_100, 8_250];
            let ownership_bps = if force_loss {
                bps_choices[1 + (splitmix64(rng) as usize % (bps_choices.len() - 1))]
            } else {
                bps_choices[splitmix64(rng) as usize % bps_choices.len()]
            };
            let rounding = ALL_ROUNDING[splitmix64(rng) as usize % ALL_ROUNDING.len()];
            let capital = 10_000 + i128::from(splitmix64(rng) % 40_000);
            let reserve = i128::from(splitmix64(rng) % 8_000) - 2_000;
            let (revenue, expense) = if force_loss || splitmix64(rng).is_multiple_of(3) {
                let rev = 1_000 + i128::from(splitmix64(rng) % 5_000);
                let exp = rev + 501 + i128::from(splitmix64(rng) % 6_000);
                (rev, exp)
            } else {
                let exp = 1_000 + i128::from(splitmix64(rng) % 5_000);
                let rev = exp + 501 + i128::from(splitmix64(rng) % 9_000);
                (rev, exp)
            };
            let has_acq = splitmix64(rng).is_multiple_of(3);
            let goodwill = if has_acq {
                500 + i128::from(splitmix64(rng) % 3_000)
            } else {
                0
            };
            let ppe_step_up = if has_acq && splitmix64(rng).is_multiple_of(2) {
                200 + i128::from(splitmix64(rng) % 1_500)
            } else {
                0
            };
            GeneratedSub {
                entity_id,
                parent_id,
                ownership_bps,
                rounding,
                capital,
                reserve,
                revenue,
                expense,
                goodwill,
                ppe_step_up,
            }
        };

        let force_loss = seed % 2 == 1;
        let subs = match topology {
            GroupTopology::SingleSub => vec![make_sub(&mut rng, 2, 1, force_loss)],
            GroupTopology::TwoSiblingSubs => vec![
                make_sub(&mut rng, 2, 1, force_loss),
                make_sub(&mut rng, 3, 1, false),
            ],
            GroupTopology::TwoTierChain => vec![
                make_sub(&mut rng, 2, 1, false),
                make_sub(&mut rng, 3, 2, force_loss),
            ],
        };

        let parent_capital = 120_000 + i128::from(splitmix64(&mut rng) % 80_000);
        let parent_revenue = 15_000 + i128::from(splitmix64(&mut rng) % 25_000);
        let parent_expense = 8_000 + i128::from(splitmix64(&mut rng) % 15_000);

        let ic_ar_ap = if splitmix64(&mut rng).is_multiple_of(2) {
            let base = 1_000 + i128::from(splitmix64(&mut rng) % 6_000);
            let fx_diff = if splitmix64(&mut rng).is_multiple_of(2) {
                i128::from(splitmix64(&mut rng) % 15) - 7
            } else {
                0
            };
            Some((base, fx_diff))
        } else {
            None
        };
        let ic_rev_exp = if splitmix64(&mut rng).is_multiple_of(2) {
            Some(500 + i128::from(splitmix64(&mut rng) % 3_000))
        } else {
            None
        };

        Self {
            seed,
            topology,
            parent_capital,
            parent_revenue,
            parent_expense,
            subs,
            ic_ar_ap,
            ic_rev_exp,
        }
    }

    fn shape_description(&self) -> String {
        format!(
            "topology={:?} subs={} ic_ar_ap={:?} ic_rev_exp={:?}",
            self.topology,
            self.subs.len(),
            self.ic_ar_ap,
            self.ic_rev_exp
        )
    }

    fn ownership_description(&self) -> String {
        self.subs
            .iter()
            .map(|s| {
                format!(
                    "{}->{}@{}bps({:?},ni={},gw={})",
                    s.parent_id,
                    s.entity_id,
                    s.ownership_bps,
                    s.rounding,
                    s.revenue - s.expense,
                    s.goodwill
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn build_inputs(&self) -> (ConsolidationInput, OracleConsolidationInput) {
        let accounts_prod = vec![
            prod_acct(1000, "Cash", 1),
            prod_acct(1300, "ICDueFrom", 1),
            prod_acct(1400, "PPE", 1),
            prod_acct(1500, "Investment", 1),
            prod_acct(1600, "Goodwill", 1),
            prod_acct(2000, "Payables", 2),
            prod_acct(2300, "ICDueTo", 2),
            prod_acct(3000, "CommonStock", 3),
            prod_acct(3100, "RetainedEarnings", 3),
            prod_acct(3200, "NCI", 3),
            prod_acct(4000, "Revenue", 4),
            prod_acct(4100, "ICRevenue", 4),
            prod_acct(5000, "Expense", 5),
            prod_acct(5100, "ICExpense", 5),
            prod_acct(5300, "FxDifference", 5),
            prod_acct(5900, "NCIIncome", 5),
        ];
        let accounts_ref = vec![
            ref_acct(1000, "Cash", AccountKind::Asset),
            ref_acct(1300, "ICDueFrom", AccountKind::Asset),
            ref_acct(1400, "PPE", AccountKind::Asset),
            ref_acct(1500, "Investment", AccountKind::Asset),
            ref_acct(1600, "Goodwill", AccountKind::Asset),
            ref_acct(2000, "Payables", AccountKind::Liability),
            ref_acct(2300, "ICDueTo", AccountKind::Liability),
            ref_acct(3000, "CommonStock", AccountKind::Equity),
            ref_acct(3100, "RetainedEarnings", AccountKind::Equity),
            ref_acct(3200, "NCI", AccountKind::Equity),
            ref_acct(4000, "Revenue", AccountKind::Revenue),
            ref_acct(4100, "ICRevenue", AccountKind::Revenue),
            ref_acct(5000, "Expense", AccountKind::Expense),
            ref_acct(5100, "ICExpense", AccountKind::Expense),
            ref_acct(5300, "FxDifference", AccountKind::Expense),
            ref_acct(5900, "NCIIncome", AccountKind::Expense),
        ];

        // Compute each parent's required investment carrying value from its direct subsidiaries.
        let mut inv_by_parent: BTreeMap<u128, i128> = BTreeMap::new();
        let mut prod_ownership = Vec::new();
        let mut ref_ownership = Vec::new();
        for sub in &self.subs {
            let controlling_cap =
                round_bps_share(sub.capital, sub.ownership_bps, sub.rounding).unwrap();
            let consideration = controlling_cap + sub.goodwill + sub.ppe_step_up;
            *inv_by_parent.entry(sub.parent_id).or_insert(0) += consideration;

            let (prod_acq, ref_acq) = if sub.goodwill > 0 || sub.ppe_step_up > 0 {
                let mut prod_comps = Vec::new();
                let mut ref_comps = Vec::new();
                if sub.ppe_step_up > 0 {
                    prod_comps.push(AcquisitionAllocationComponent {
                        entity_id: id128(sub.subsidiary_id()),
                        account_id: 1400,
                        side: 0,
                        mantissa: sub.ppe_step_up,
                        label: "ppe-step-up".into(),
                    });
                    ref_comps.push(OracleAcquisitionComponent {
                        entity_id: sub.subsidiary_id(),
                        account_id: 1400,
                        side: 0,
                        mantissa: sub.ppe_step_up,
                    });
                }
                (
                    Some(AcquisitionAllocationSpec {
                        unit_id: USD_UNIT,
                        consideration_mantissa: consideration,
                        historical_equity_mantissa: sub.capital,
                        goodwill_account_id: (sub.goodwill > 0).then_some(1600),
                        goodwill_mantissa: sub.goodwill,
                        components: prod_comps,
                        evidence_oid: Oid([0x42; 32]),
                    }),
                    Some(OracleAcquisitionSpec {
                        consideration,
                        historical_equity: sub.capital,
                        goodwill_account_id: (sub.goodwill > 0).then_some(1600),
                        goodwill: sub.goodwill,
                        components: ref_comps,
                    }),
                )
            } else {
                (None, None)
            };

            prod_ownership.push(OwnershipSpec {
                parent_entity: id128(sub.parent_id),
                subsidiary_entity: id128(sub.entity_id),
                ownership_bps: sub.ownership_bps,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: (sub.ownership_bps < 10_000).then_some(3200),
                nci_income_account_id: (sub.ownership_bps < 10_000).then_some(5900),
                rounding_law: to_prod_rounding(sub.rounding),
                acquisition_allocation: prod_acq,
            });
            ref_ownership.push(OracleOwnershipLink {
                parent_entity: sub.parent_id,
                subsidiary_entity: sub.entity_id,
                ownership_bps: sub.ownership_bps,
                effective_from: date(2026, 1, 1),
                effective_through: None,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: (sub.ownership_bps < 10_000).then_some(3200),
                nci_income_account_id: (sub.ownership_bps < 10_000).then_some(5900),
                rounding_law: sub.rounding,
                acquisition: ref_acq,
            });
        }

        // Helper to assemble balanced stock and income rows for an entity.
        let build_entity = |entity_id: u128,
                            capital: i128,
                            reserve: i128,
                            rev: i128,
                            exp: i128,
                            investment: i128,
                            ic_ar: i128,
                            ic_ap: i128,
                            ic_rev: i128,
                            ic_exp: i128| {
            // Balance sheet equation: Cash + Investment + IC_AR - IC_AP - Payables = Capital + Reserve + (Rev + IC_Rev - Exp - IC_Exp).
            // Ensure Cash >= 0 by parking any shortfall in Payables (Liability 2000).
            let equity_total = capital + reserve + (rev + ic_rev - exp - ic_exp);
            let raw_cash = equity_total + ic_ap - investment - ic_ar;
            let (cash, payables) = if raw_cash >= 0 {
                (raw_cash, 0)
            } else {
                (10_000, 10_000 - raw_cash)
            };

            let mut p_stock = Vec::new();
            let mut r_stock = Vec::new();
            let mut push_stock = |acct: u128, dr: i128, cr: i128| {
                if dr != 0 || cr != 0 {
                    p_stock.push(prod_bal(acct, USD_UNIT, dr, cr));
                    r_stock.push(ref_bal(acct, dr, cr));
                }
            };
            push_stock(1000, cash, 0);
            push_stock(1300, ic_ar, 0);
            push_stock(1500, investment, 0);
            push_stock(2000, 0, payables);
            push_stock(2300, 0, ic_ap);
            push_stock(3000, 0, capital);
            if reserve >= 0 {
                push_stock(3100, 0, reserve);
            } else {
                push_stock(3100, -reserve, 0);
            }
            push_stock(4000, 0, rev);
            push_stock(4100, 0, ic_rev);
            push_stock(5000, exp, 0);
            push_stock(5100, ic_exp, 0);

            let mut p_inc = Vec::new();
            let mut r_inc = Vec::new();
            let mut push_inc = |acct: u128, dr: i128, cr: i128| {
                if dr != 0 || cr != 0 {
                    p_inc.push(prod_bal(acct, USD_UNIT, dr, cr));
                    r_inc.push(ref_bal(acct, dr, cr));
                }
            };
            push_inc(4000, 0, rev);
            push_inc(4100, 0, ic_rev);
            push_inc(5000, exp, 0);
            push_inc(5100, ic_exp, 0);

            (
                EntityMemberInput {
                    entity_id: id128(entity_id),
                    book_id: id128(100 + entity_id),
                    known_at: 10,
                    balances: p_stock,
                },
                EntityMemberInput {
                    entity_id: id128(entity_id),
                    book_id: id128(100 + entity_id),
                    known_at: 10,
                    balances: p_inc,
                },
                OracleMember {
                    entity_id,
                    balances: r_stock,
                },
                OracleMember {
                    entity_id,
                    balances: r_inc,
                },
            )
        };

        let mut prod_stock_members = Vec::new();
        let mut prod_inc_members = Vec::new();
        let mut ref_stock_members = Vec::new();
        let mut ref_inc_members = Vec::new();

        let (ic_ar_p, ic_ap_s, _ic_diff) = match self.ic_ar_ap {
            Some((base, diff)) => (base + diff, base, diff),
            None => (0, 0, 0),
        };
        let ic_rev_p = self.ic_rev_exp.unwrap_or(0);

        // Parent (entity 1)
        let (ps, pi, rs, ri) = build_entity(
            1,
            self.parent_capital,
            0,
            self.parent_revenue,
            self.parent_expense,
            inv_by_parent.get(&1).copied().unwrap_or(0),
            ic_ar_p,
            0,
            ic_rev_p,
            0,
        );
        prod_stock_members.push(ps);
        prod_inc_members.push(pi);
        ref_stock_members.push(rs);
        ref_inc_members.push(ri);

        // Subsidiaries
        for (idx, sub) in self.subs.iter().enumerate() {
            let (ap, ic_exp) = if idx == 0 {
                (ic_ap_s, ic_rev_p)
            } else {
                (0, 0)
            };
            let (ps, pi, rs, ri) = build_entity(
                sub.entity_id,
                sub.capital,
                sub.reserve,
                sub.revenue,
                sub.expense,
                inv_by_parent.get(&sub.entity_id).copied().unwrap_or(0),
                0,
                ap,
                0,
                ic_exp,
            );
            prod_stock_members.push(ps);
            prod_inc_members.push(pi);
            ref_stock_members.push(rs);
            ref_inc_members.push(ri);
        }

        let mut prod_pairs = Vec::new();
        let mut ref_stock_pairs = Vec::new();
        let mut ref_inc_pairs = Vec::new();
        if let Some((base, diff)) = self.ic_ar_ap
            && let Some(sub0) = self.subs.first()
        {
            prod_pairs.push(IntercompanyPairSpec {
                pair_code: "IC-AR-AP".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: id128(1),
                account_a: 1300,
                entity_b: id128(sub0.entity_id),
                account_b: 2300,
                difference_account: (diff != 0).then_some(5300),
                max_fx_residual: diff.abs(),
            });
            ref_stock_pairs.push(OracleIntercompanyPair {
                pair_code: "IC-AR-AP".into(),
                kind: OraclePairKind::ReceivablePayable,
                entity_a: 1,
                account_a: 1300,
                entity_a_net: base + diff,
                entity_b: sub0.entity_id,
                account_b: 2300,
                entity_b_net: -base,
                difference_leg: (diff != 0).then_some((5300, diff)),
            });
        }
        if let Some(amt) = self.ic_rev_exp
            && let Some(sub0) = self.subs.first()
        {
            prod_pairs.push(IntercompanyPairSpec {
                pair_code: "IC-REV-EXP".into(),
                kind: IntercompanyPairKind::ReciprocalRevenueExpense,
                entity_a: id128(1),
                account_a: 4100,
                entity_b: id128(sub0.entity_id),
                account_b: 5100,
                difference_account: None,
                max_fx_residual: 0,
            });
            let r_pair = OracleIntercompanyPair {
                pair_code: "IC-REV-EXP".into(),
                kind: OraclePairKind::RevenueExpense,
                entity_a: 1,
                account_a: 4100,
                entity_a_net: -amt,
                entity_b: sub0.entity_id,
                account_b: 5100,
                entity_b_net: amt,
                difference_leg: None,
            };
            ref_stock_pairs.push(r_pair.clone());
            ref_inc_pairs.push(r_pair);
        }

        let prod_input = ConsolidationInput {
            consolidation_book_id: id128(999),
            branch_id: Id128::TRUNK,
            known_at: 10,
            period: "2026-Q4".into(),
            effective_through: date(2026, 12, 31),
            accounts: accounts_prod,
            units: vec![USD_UNIT],
            members: prod_stock_members,
            intercompany_pairs: prod_pairs,
            intercompany_accounts: vec![],
            ownership: prod_ownership,
            income: IncomeInput {
                periods: vec!["2026-Q4".into()],
                effective_from: date(2026, 10, 1),
                members: prod_inc_members,
            },
        };
        let ref_input = OracleConsolidationInput {
            as_of: date(2026, 12, 31),
            accounts: accounts_ref,
            stock_members: ref_stock_members,
            income_members: ref_inc_members,
            income_segments: vec![],
            ownership: ref_ownership,
            stock_pairs: ref_stock_pairs,
            income_pairs: ref_inc_pairs,
            intercompany_accounts: vec![],
            foreign_translations: vec![],
        };
        (prod_input, ref_input)
    }
}

impl GeneratedSub {
    fn subsidiary_id(&self) -> u128 {
        self.entity_id
    }
}

fn apply_mutant(
    group: &GeneratedGroup,
    run: &ConsolidationRun,
    mutant: NciMutant,
) -> (i128, i128, i128, i128, i128, i128, i128, i128) {
    let assets = stmt_line(&run.balance_sheet, "assets");
    let liabilities = stmt_line(&run.balance_sheet, "liabilities");
    let total_equity = stmt_line(&run.balance_sheet, "total_equity");
    let eq_rec = &run.equity_reconciliations[0];
    let mut nci_eq = eq_rec.non_controlling_interest_equity;
    let mut ctrl_eq = eq_rec.controlling_interest_equity;
    let rev = stmt_line(&run.income_statement, "revenue");
    let mut exp = stmt_line(&run.income_statement, "expense");
    let mut ctrl_ni = stmt_line(&run.income_statement, "net_income");

    match mutant {
        NciMutant::None => {}
        NciMutant::SwapParentAndNci => {
            // Mutate production NCI attribution by swapping parent and NCI equity
            // and replacing controlling NI with the NCI share on partly-owned groups.
            if group.subs.iter().any(|s| s.ownership_bps < 10_000) {
                core::mem::swap(&mut nci_eq, &mut ctrl_eq);
                let nci_inc_delta: i128 = run
                    .income_eliminations
                    .iter()
                    .filter(|e| e.code.starts_with("ELIM-NCI-"))
                    .flat_map(|e| &e.legs)
                    .filter(|l| l.account_id == 5900)
                    .map(|l| l.debits - l.credits)
                    .sum();
                let combined_ni = ctrl_ni + nci_inc_delta;
                ctrl_ni = nci_inc_delta;
                exp = rev - ctrl_ni;
                let _ = combined_ni;
            }
        }
        NciMutant::DropLossAllocation => {
            // Mutate production NCI loss attribution: refuse to allocate negative
            // subsidiary earnings to NCI (keeping NCI share >= 0).
            let mut dropped_loss_nci = 0i128;
            for elim in &run.income_eliminations {
                if !elim.code.starts_with("ELIM-NCI-") {
                    continue;
                }
                for leg in &elim.legs {
                    if leg.account_id == 5900 && leg.credits > 0 {
                        // A credit to 5900 is a negative NCI share (loss absorbed by NCI).
                        dropped_loss_nci += leg.credits;
                    }
                }
            }
            if dropped_loss_nci > 0 {
                // Dropping the loss credit to 5900 raises expense, lowers controlling NI,
                // and leaves NCI equity artificially higher by `dropped_loss_nci`.
                exp += dropped_loss_nci;
                ctrl_ni -= dropped_loss_nci;
                nci_eq += dropped_loss_nci;
                ctrl_eq -= dropped_loss_nci;
            }
        }
    }

    (
        assets,
        liabilities,
        total_equity,
        nci_eq,
        ctrl_eq,
        rev,
        exp,
        ctrl_ni,
    )
}

fn compare_group(group: &GeneratedGroup, mutant: NciMutant) -> ComparisonSummary {
    let (prod_in, ref_in) = group.build_inputs();
    let prod_run = consolidate(&prod_in).expect("production consolidate must succeed");
    let oracle_out: OracleConsolidationOutput =
        consolidate_group(&ref_in).expect("reference consolidate_group must succeed");
    assert_eq!(oracle_out.balance_sheet_residual, 0);

    let (p_assets, p_liab, p_eq, p_nci_eq, p_ctrl_eq, p_rev, p_exp, p_ctrl_ni) =
        apply_mutant(group, &prod_run, mutant);

    let lines = vec![
        ("assets", p_assets, oracle_out.total_assets),
        ("liabilities", p_liab, oracle_out.total_liabilities),
        ("total_equity", p_eq, oracle_out.total_equity),
        (
            "non_controlling_interest_equity",
            p_nci_eq,
            oracle_out.non_controlling_interest_equity,
        ),
        (
            "controlling_interest_equity",
            p_ctrl_eq,
            oracle_out.controlling_interest_equity,
        ),
        ("revenue", p_rev, oracle_out.total_revenue),
        ("expense", p_exp, oracle_out.total_expense),
        (
            "controlling_net_income",
            p_ctrl_ni,
            oracle_out.controlling_net_income,
        ),
    ];

    let first_difference = lines
        .iter()
        .find(|(_, p, o)| p != o)
        .map(|(name, p, o)| format!("{name}: production={p} vs oracle={o} (delta={})", p - o));

    ComparisonSummary {
        seed: group.seed,
        group_shape: group.shape_description(),
        ownership_desc: group.ownership_description(),
        lines,
        first_difference,
    }
}

/// Deterministic shrinker: simplifies a failing `GeneratedGroup` down to a
/// minimal counterexample while preserving the differential failure.
fn shrink_failing_group(initial: &GeneratedGroup, mutant: NciMutant) -> GeneratedGroup {
    let mut cur = initial.clone();
    let still_fails =
        |cand: &GeneratedGroup| compare_group(cand, mutant).first_difference.is_some();
    assert!(still_fails(&cur), "shrinker called on non-failing group");

    // 1. Try reducing to each single direct subsidiary.
    if cur.subs.len() > 1 {
        for idx in 0..cur.subs.len() {
            let mut sub = cur.subs[idx].clone();
            sub.parent_id = 1;
            sub.entity_id = 2;
            let cand = GeneratedGroup {
                topology: GroupTopology::SingleSub,
                subs: vec![sub],
                ..cur.clone()
            };
            if still_fails(&cand) {
                cur = cand;
                break;
            }
        }
    }

    // 2. Try dropping intercompany pairs.
    if cur.ic_ar_ap.is_some() {
        let mut cand = cur.clone();
        cand.ic_ar_ap = None;
        if still_fails(&cand) {
            cur = cand;
        }
    }
    if cur.ic_rev_exp.is_some() {
        let mut cand = cur.clone();
        cand.ic_rev_exp = None;
        if still_fails(&cand) {
            cur = cand;
        }
    }

    // 3. Try zeroing goodwill, PP&E step-up, reserves, and parent income.
    for i in 0..cur.subs.len() {
        for field in 0..3 {
            let mut cand = cur.clone();
            match field {
                0 => cand.subs[i].goodwill = 0,
                1 => cand.subs[i].ppe_step_up = 0,
                _ => cand.subs[i].reserve = 0,
            }
            if still_fails(&cand) {
                cur = cand;
            }
        }
    }
    {
        let mut cand = cur.clone();
        cand.parent_revenue = 0;
        cand.parent_expense = 0;
        cand.parent_capital = 10_000;
        if still_fails(&cand) {
            cur = cand;
        }
    }

    // 4. Shrink subsidiary capital/revenue/expense magnitudes by halving.
    for _ in 0..10 {
        let mut progressed = false;
        for i in 0..cur.subs.len() {
            let mut cand = cur.clone();
            cand.subs[i].capital = (cand.subs[i].capital / 2).max(100);
            cand.subs[i].revenue /= 2;
            cand.subs[i].expense /= 2;
            if (cand.subs[i].capital != cur.subs[i].capital
                || cand.subs[i].revenue != cur.subs[i].revenue
                || cand.subs[i].expense != cur.subs[i].expense)
                && still_fails(&cand)
            {
                cur = cand;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    cur
}

fn format_failure_log(
    initial: &ComparisonSummary,
    shrunk_group: &GeneratedGroup,
    shrunk_summary: &ComparisonSummary,
) -> String {
    let lines_fmt: Vec<String> = shrunk_summary
        .lines
        .iter()
        .map(|(k, p, o)| format!("{k}: prod={p} oracle={o}"))
        .collect();
    format!(
        "seed={} group_shape=[{}] ownership=[{}] first_difference=[{}] | shrunk_case: shape=[{}] ownership=[{}] lines=[{}]",
        initial.seed,
        initial.group_shape,
        initial.ownership_desc,
        initial.first_difference.as_deref().unwrap_or("none"),
        shrunk_group.shape_description(),
        shrunk_group.ownership_description(),
        lines_fmt.join(", ")
    )
}

fn compare_translated_foreign_groups() {
    let units = UnitRegistry::embedded().expect("units.toml");
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;

    let rate_doc = |num: u128, den: u128, day: DateDay, purpose: FxRatePurpose| {
        FxRateDocument::new(
            FxRateTerms {
                base_unit: units.lookup("USD").unwrap(),
                quote_unit: units.lookup("CAD").unwrap(),
                rate_num: num,
                rate_den: den,
                rounding: RoundingLaw::HalfEven,
            },
            day,
            1,
            purpose,
            "diff-fixture",
        )
        .unwrap()
    };

    let mut rng = 0xCAFE_BABE_2026_1221u64;
    for case_idx in 0..12u64 {
        let bps = [10_000u16, 8_000, 7_500, 6_000][case_idx as usize % 4];
        let cap_cad = 10_000 + i128::from(splitmix64(&mut rng) % 20_000) * 10;
        let rev_cad = 2_000 + i128::from(splitmix64(&mut rng) % 8_000);
        let exp_cad = 1_000 + i128::from(splitmix64(&mut rng) % 9_000);
        let div_cad = if case_idx % 2 == 0 {
            500 + i128::from(splitmix64(&mut rng) % 1_500)
        } else {
            0
        };
        let ap_cad = 2_000;
        // Cash balances CAD stock: Cash - AP = Cap - Div + Rev - Exp
        let cash_cad = (cap_cad - div_cad + rev_cad - exp_cad + ap_cad).max(5_000);
        let ap_adj = cash_cad - (cap_cad - div_cad + rev_cad - exp_cad);

        let hist_num = 70 + (case_idx % 5) as u128;
        let avg_num = 72 + (case_idx % 4) as u128;
        let close_num = 75 + (case_idx % 6) as u128;
        let div_num = 74;

        let hist_rate = OracleRate {
            from_scale: 2,
            to_scale: 2,
            rate_num: hist_num,
            rate_den: 100,
            rounding_law: RoundingLawId::HalfEven,
        };
        let avg_rate = OracleRate {
            from_scale: 2,
            to_scale: 2,
            rate_num: avg_num,
            rate_den: 100,
            rounding_law: RoundingLawId::HalfEven,
        };
        let close_rate = OracleRate {
            from_scale: 2,
            to_scale: 2,
            rate_num: close_num,
            rate_den: 100,
            rounding_law: RoundingLawId::HalfEven,
        };
        let div_rate = OracleRate {
            from_scale: 2,
            to_scale: 2,
            rate_num: div_num,
            rate_den: 100,
            rounding_law: RoundingLawId::HalfEven,
        };

        // Parent carries investment at controlling share of translated historical capital.
        let cap_usd = fa_reference::consolidation::convert_signed_rate(cap_cad, hist_rate).unwrap();
        let inv_usd = round_bps_share(cap_usd, bps, RoundingLawId::HalfEven).unwrap();
        let parent_cash = 25_000;
        let parent_cap = parent_cash + inv_usd;

        let group_accts = vec![
            prod_acct(1000, "Cash", 1),
            prod_acct(1500, "Investment", 1),
            prod_acct(2000, "Payables", 2),
            prod_acct(3000, "Capital", 3),
            prod_acct(3100, "Retained", 3),
            prod_acct(3200, "NCI", 3),
            prod_acct(3300, "CTA", 3),
            prod_acct(3400, "Dividends", 3),
            prod_acct(4000, "Revenue", 4),
            prod_acct(5000, "Expense", 5),
            prod_acct(5900, "NCIIncome", 5),
        ];

        let mut sub_stock_prod = vec![
            prod_bal(1, cad, cash_cad, 0),
            prod_bal(2, cad, 0, ap_adj),
            prod_bal(3, cad, 0, cap_cad),
            prod_bal(5, cad, 0, rev_cad),
            prod_bal(6, cad, exp_cad, 0),
        ];
        let mut sub_stock_ref = vec![
            ref_bal(1000, cash_cad, 0),
            ref_bal(2000, 0, ap_adj),
            ref_bal(3000, 0, cap_cad),
            ref_bal(4000, 0, rev_cad),
            ref_bal(5000, exp_cad, 0),
        ];
        let mut eq_layers_prod = vec![EquityTranslationLayer {
            account_id: 3,
            historical_date: date(2026, 1, 1),
            activity_date: date(2026, 1, 1),
            net: -cap_cad,
            dividend: false,
        }];
        let mut eq_layers_ref = vec![OracleEquityLayer {
            account_id: 3000,
            net_functional: -cap_cad,
            rate: hist_rate,
            is_dividend: false,
        }];
        let mut hist_docs = vec![rate_doc(
            hist_num,
            100,
            date(2026, 1, 1),
            FxRatePurpose::SpotClose,
        )];
        if div_cad > 0 {
            sub_stock_prod.push(prod_bal(8, cad, div_cad, 0));
            sub_stock_ref.push(ref_bal(3400, div_cad, 0));
            eq_layers_prod.push(EquityTranslationLayer {
                account_id: 8,
                historical_date: date(2026, 1, 20),
                activity_date: date(2026, 1, 20),
                net: div_cad,
                dividend: true,
            });
            eq_layers_ref.push(OracleEquityLayer {
                account_id: 3400,
                net_functional: div_cad,
                rate: div_rate,
                is_dividend: true,
            });
            hist_docs.push(rate_doc(
                div_num,
                100,
                date(2026, 1, 20),
                FxRatePurpose::SpotClose,
            ));
        }

        let mb_input = MultiBookConsolidationInput {
            consolidation_book_id: id128(900 + u128::from(case_idx)),
            branch_id: Id128::TRUNK,
            known_at: 20,
            period: "2026-01".into(),
            effective_from: date(2026, 1, 1),
            effective_through: date(2026, 1, 31),
            reporting_unit: usd,
            accounts: group_accts,
            members: vec![
                BookMemberInput {
                    entity_id: id128(1),
                    snapshot: BookSnapshot {
                        book_id: id128(10),
                        branch_id: Id128::TRUNK,
                        known_at: 20,
                        period: "2026-01".into(),
                        effective_from: date(2026, 1, 1),
                        effective_through: date(2026, 1, 31),
                        source_digest: Oid([10; 32]),
                    },
                    functional_unit: usd,
                    accounts: vec![
                        prod_acct(1, "Bank", 1),
                        prod_acct(2, "Investment", 1),
                        prod_acct(3, "Capital", 3),
                    ],
                    mapping: ChartMapping {
                        version: 1,
                        entries: vec![
                            AccountMapping {
                                source_account_id: 1,
                                group_account_id: 1000,
                            },
                            AccountMapping {
                                source_account_id: 2,
                                group_account_id: 1500,
                            },
                            AccountMapping {
                                source_account_id: 3,
                                group_account_id: 3000,
                            },
                        ],
                    },
                    stock: vec![
                        prod_bal(1, usd, parent_cash, 0),
                        prod_bal(2, usd, inv_usd, 0),
                        prod_bal(3, usd, 0, parent_cap),
                    ],
                    income: vec![],
                    intercompany: vec![],
                },
                BookMemberInput {
                    entity_id: id128(2),
                    snapshot: BookSnapshot {
                        book_id: id128(20),
                        branch_id: Id128::TRUNK,
                        known_at: 20,
                        period: "2026-01".into(),
                        effective_from: date(2026, 1, 1),
                        effective_through: date(2026, 1, 31),
                        source_digest: Oid([20; 32]),
                    },
                    functional_unit: cad,
                    accounts: vec![
                        prod_acct(1, "CADBank", 1),
                        prod_acct(2, "AP", 2),
                        prod_acct(3, "Shares", 3),
                        prod_acct(4, "Retained", 3),
                        prod_acct(5, "Sales", 4),
                        prod_acct(6, "Costs", 5),
                        prod_acct(8, "Dividends", 3),
                    ],
                    mapping: ChartMapping {
                        version: 1,
                        entries: vec![
                            AccountMapping {
                                source_account_id: 1,
                                group_account_id: 1000,
                            },
                            AccountMapping {
                                source_account_id: 2,
                                group_account_id: 2000,
                            },
                            AccountMapping {
                                source_account_id: 3,
                                group_account_id: 3000,
                            },
                            AccountMapping {
                                source_account_id: 4,
                                group_account_id: 3100,
                            },
                            AccountMapping {
                                source_account_id: 5,
                                group_account_id: 4000,
                            },
                            AccountMapping {
                                source_account_id: 6,
                                group_account_id: 5000,
                            },
                            AccountMapping {
                                source_account_id: 8,
                                group_account_id: 3400,
                            },
                        ],
                    },
                    stock: sub_stock_prod,
                    income: vec![prod_bal(5, cad, 0, rev_cad), prod_bal(6, cad, exp_cad, 0)],
                    intercompany: vec![],
                },
            ],
            ownership: vec![OwnershipSpec {
                parent_entity: id128(1),
                subsidiary_entity: id128(2),
                ownership_bps: bps,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: (bps < 10_000).then_some(3200),
                nci_income_account_id: (bps < 10_000).then_some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
        };

        let plan = CurrentRateMemberTranslation {
            entity_id: id128(2),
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
            equity_layers: eq_layers_prod,
            closing_rate: rate_doc(
                close_num,
                100,
                date(2026, 1, 31),
                FxRatePurpose::PeriodClose,
            ),
            average_rate: rate_doc(
                avg_num,
                100,
                date(2026, 1, 31),
                FxRatePurpose::PeriodAverage,
            ),
            historical_rates: hist_docs,
        };

        let cx = asupersync::Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
        let prod_res = consolidate_multi_book_translated(
            &mut budget,
            &mb_input,
            std::slice::from_ref(&plan),
            &units,
            TranslatedConsolidationOptions::default(),
        )
        .expect("translated multi-book consolidation must succeed")
        .run;

        let oracle_res = consolidate_group(&OracleConsolidationInput {
            as_of: date(2026, 1, 31),
            accounts: vec![
                ref_acct(1000, "Cash", AccountKind::Asset),
                ref_acct(1500, "Investment", AccountKind::Asset),
                ref_acct(2000, "Payables", AccountKind::Liability),
                ref_acct(3000, "Capital", AccountKind::Equity),
                ref_acct(3100, "Retained", AccountKind::Equity),
                ref_acct(3200, "NCI", AccountKind::Equity),
                ref_acct(3300, "CTA", AccountKind::Equity),
                ref_acct(3400, "Dividends", AccountKind::Equity),
                ref_acct(4000, "Revenue", AccountKind::Revenue),
                ref_acct(5000, "Expense", AccountKind::Expense),
                ref_acct(5900, "NCIIncome", AccountKind::Expense),
            ],
            stock_members: vec![
                OracleMember {
                    entity_id: 1,
                    balances: vec![
                        ref_bal(1000, parent_cash, 0),
                        ref_bal(1500, inv_usd, 0),
                        ref_bal(3000, 0, parent_cap),
                    ],
                },
                OracleMember {
                    entity_id: 2,
                    balances: sub_stock_ref,
                },
            ],
            income_members: vec![
                OracleMember {
                    entity_id: 1,
                    balances: vec![],
                },
                OracleMember {
                    entity_id: 2,
                    balances: vec![ref_bal(4000, 0, rev_cad), ref_bal(5000, exp_cad, 0)],
                },
            ],
            income_segments: vec![],
            ownership: vec![OracleOwnershipLink {
                parent_entity: 1,
                subsidiary_entity: 2,
                ownership_bps: bps,
                effective_from: date(2026, 1, 1),
                effective_through: None,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: (bps < 10_000).then_some(3200),
                nci_income_account_id: (bps < 10_000).then_some(5900),
                rounding_law: RoundingLawId::HalfEven,
                acquisition: None,
            }],
            stock_pairs: vec![],
            income_pairs: vec![],
            intercompany_accounts: vec![],
            foreign_translations: vec![OracleForeignTranslation {
                entity_id: 2,
                retained_earnings_account_id: 3100,
                cta_account_id: 3300,
                opening: OracleTranslationOpening::default(),
                equity_layers: eq_layers_ref,
                closing_rate: close_rate,
                average_rate: avg_rate,
            }],
        })
        .expect("oracle foreign consolidation must succeed");

        let p_tr = &prod_res.translations[0].statement;
        let o_tr = &oracle_res.translations[0];
        assert_eq!(
            p_tr.translated_net_income_reporting, o_tr.translated_net_income_reporting,
            "foreign case {case_idx}: translated NI mismatch"
        );
        assert_eq!(
            p_tr.cta_schedule.ending_cumulative_cta_credit, o_tr.ending_cumulative_cta_credit,
            "foreign case {case_idx}: ending CTA mismatch"
        );
        assert_eq!(
            stmt_line(&prod_res.group.run.balance_sheet, "assets"),
            oracle_res.total_assets,
            "foreign case {case_idx}: assets mismatch"
        );
        assert_eq!(
            stmt_line(&prod_res.group.run.balance_sheet, "liabilities"),
            oracle_res.total_liabilities,
            "foreign case {case_idx}: liabilities mismatch"
        );
        assert_eq!(
            stmt_line(&prod_res.group.run.balance_sheet, "total_equity"),
            oracle_res.total_equity,
            "foreign case {case_idx}: total_equity mismatch"
        );
        assert_eq!(
            prod_res.group.run.equity_reconciliations[0].non_controlling_interest_equity,
            oracle_res.non_controlling_interest_equity,
            "foreign case {case_idx}: NCI equity mismatch"
        );
        assert_eq!(
            prod_res.group.run.equity_reconciliations[0].controlling_interest_equity,
            oracle_res.controlling_interest_equity,
            "foreign case {case_idx}: controlling equity mismatch"
        );
        assert_eq!(
            stmt_line(&prod_res.group.run.income_statement, "net_income"),
            oracle_res.controlling_net_income,
            "foreign case {case_idx}: controlling NI mismatch"
        );
    }
}

fn compare_generated_equity_roll_forwards() {
    let prod_accounts = vec![
        prod_acct(3000, "CommonStock", 3),
        prod_acct(3100, "RetainedEarnings", 3),
        prod_acct(3300, "AOCI", 3),
        prod_acct(4000, "Revenue", 4),
        prod_acct(5000, "Expense", 5),
    ];
    let ref_accounts = vec![
        OracleEquityAccount {
            id: 3000,
            code: "CommonStock".into(),
            kind: EquityAccountKind::Equity,
            component: EquityComponent::ContributedCapital,
        },
        OracleEquityAccount {
            id: 3100,
            code: "RetainedEarnings".into(),
            kind: EquityAccountKind::Equity,
            component: EquityComponent::RetainedEarnings,
        },
        OracleEquityAccount {
            id: 3300,
            code: "AOCI".into(),
            kind: EquityAccountKind::Equity,
            component: EquityComponent::Aoci,
        },
        OracleEquityAccount {
            id: 4000,
            code: "Revenue".into(),
            kind: EquityAccountKind::Revenue,
            component: EquityComponent::RetainedEarnings,
        },
        OracleEquityAccount {
            id: 5000,
            code: "Expense".into(),
            kind: EquityAccountKind::Expense,
            component: EquityComponent::RetainedEarnings,
        },
    ];

    let mut rng = 0xE017_2026_55AA_1122u64;
    for seed in 0..48u64 {
        let open_cs = 20_000 + i128::from(splitmix64(&mut rng) % 80_000);
        let open_re = 5_000 + i128::from(splitmix64(&mut rng) % 30_000);
        let open_aoci = i128::from(splitmix64(&mut rng) % 6_000);
        let rev = 5_000 + i128::from(splitmix64(&mut rng) % 40_000);
        let exp = 5_000 + i128::from(splitmix64(&mut rng) % 45_000);
        let ni = rev - exp;
        let issuance = i128::from(splitmix64(&mut rng) % 15_000);
        let dividend = i128::from(splitmix64(&mut rng) % 5_000);
        let oci = i128::from(splitmix64(&mut rng) % 4_000) - 2_000;
        let ppa = i128::from(splitmix64(&mut rng) % 3_000) - 1_500;
        let do_close = seed % 2 == 0;

        let mut prod_movs = Vec::new();
        let mut ref_movs = Vec::new();
        let mut leg_idx = 0u32;
        let mut push_mov = |acct: u128,
                            day: DateDay,
                            class: EntryClass,
                            p_kind: EquityActivityKind,
                            r_kind: OracleEquityMovementKind,
                            dr: i128,
                            cr: i128| {
            if dr == 0 && cr == 0 {
                return;
            }
            prod_movs.push(EquityMovement {
                entry_digest: [seed as u8; 32],
                leg_index: leg_idx,
                recorded_seq: 5,
                effective_day: day,
                class,
                kind: p_kind,
                account_id: acct,
                unit_id: USD_UNIT,
                debits: dr,
                credits: cr,
                case_ordinal: None,
                relates_to: None,
            });
            ref_movs.push(OracleEquityMovement {
                account_id: acct,
                unit_id: USD_UNIT,
                effective_day: day,
                kind: r_kind,
                debits: dr,
                credits: cr,
            });
            leg_idx += 1;
        };

        if ppa > 0 {
            push_mov(
                3100,
                date(2026, 1, 1),
                EntryClass::PRIOR_PERIOD_ADJUSTMENT,
                EquityActivityKind::PriorPeriodAdjustment,
                OracleEquityMovementKind::PriorPeriodAdjustment,
                0,
                ppa,
            );
        } else if ppa < 0 {
            push_mov(
                3100,
                date(2026, 1, 1),
                EntryClass::PRIOR_PERIOD_ADJUSTMENT,
                EquityActivityKind::PriorPeriodAdjustment,
                OracleEquityMovementKind::PriorPeriodAdjustment,
                -ppa,
                0,
            );
        }
        if issuance > 0 {
            push_mov(
                3000,
                date(2026, 4, 1),
                EntryClass::ORIGINAL,
                EquityActivityKind::Issuance,
                OracleEquityMovementKind::Contribution,
                0,
                issuance,
            );
        }
        if dividend > 0 {
            push_mov(
                3100,
                date(2026, 9, 1),
                EntryClass::ORIGINAL,
                EquityActivityKind::Distribution,
                OracleEquityMovementKind::Distribution,
                dividend,
                0,
            );
        }
        if oci > 0 {
            push_mov(
                3300,
                date(2026, 12, 31),
                EntryClass::ADJUSTING,
                EquityActivityKind::OtherEquity,
                OracleEquityMovementKind::Oci,
                0,
                oci,
            );
        } else if oci < 0 {
            push_mov(
                3300,
                date(2026, 12, 31),
                EntryClass::ADJUSTING,
                EquityActivityKind::OtherEquity,
                OracleEquityMovementKind::Oci,
                -oci,
                0,
            );
        }

        let (close_re_extra_dr, close_re_extra_cr, close_rev_dr, close_exp_cr) = if do_close {
            push_mov(
                4000,
                date(2026, 12, 31),
                EntryClass::CLOSING,
                EquityActivityKind::ClosingTransfer,
                OracleEquityMovementKind::ClosingTransfer,
                rev,
                0,
            );
            push_mov(
                5000,
                date(2026, 12, 31),
                EntryClass::CLOSING,
                EquityActivityKind::ClosingTransfer,
                OracleEquityMovementKind::ClosingTransfer,
                0,
                exp,
            );
            if ni > 0 {
                push_mov(
                    3100,
                    date(2026, 12, 31),
                    EntryClass::CLOSING,
                    EquityActivityKind::ClosingTransfer,
                    OracleEquityMovementKind::ClosingTransfer,
                    0,
                    ni,
                );
                (0, ni, rev, exp)
            } else if ni < 0 {
                push_mov(
                    3100,
                    date(2026, 12, 31),
                    EntryClass::CLOSING,
                    EquityActivityKind::ClosingTransfer,
                    OracleEquityMovementKind::ClosingTransfer,
                    -ni,
                    0,
                );
                (-ni, 0, rev, exp)
            } else {
                (0, 0, rev, exp)
            }
        } else {
            (0, 0, 0, 0)
        };

        let re_dr = dividend + (-ppa).max(0) + close_re_extra_dr;
        let re_cr = open_re + ppa.max(0) + close_re_extra_cr;
        let aoci_dr = (-oci).max(0);
        let aoci_cr = open_aoci + oci.max(0);

        let open_prod = vec![
            prod_bal(3000, USD_UNIT, 0, open_cs),
            prod_bal(3100, USD_UNIT, 0, open_re),
            prod_bal(3300, USD_UNIT, 0, open_aoci),
        ];
        let close_prod = vec![
            prod_bal(3000, USD_UNIT, 0, open_cs + issuance),
            prod_bal(3100, USD_UNIT, re_dr, re_cr),
            prod_bal(3300, USD_UNIT, aoci_dr, aoci_cr),
            prod_bal(4000, USD_UNIT, close_rev_dr, rev),
            prod_bal(5000, USD_UNIT, exp, close_exp_cr),
        ];
        let open_ref: Vec<_> = open_prod
            .iter()
            .map(|b| OracleEquityBalance {
                account_id: b.account_id,
                unit_id: b.unit_id,
                debits: b.debits,
                credits: b.credits,
            })
            .collect();
        let close_ref: Vec<_> = close_prod
            .iter()
            .map(|b| OracleEquityBalance {
                account_id: b.account_id,
                unit_id: b.unit_id,
                debits: b.debits,
                credits: b.credits,
            })
            .collect();

        let mut ni_map = BTreeMap::new();
        ni_map.insert(USD_UNIT, ni);

        let prod_rf = prod_equity_roll_forward(&EquityRollForwardInput {
            book_id: id128(500 + u128::from(seed)),
            branch_id: Id128::TRUNK,
            known_at: 10,
            label: "2026".into(),
            effective_from: date(2026, 1, 1),
            effective_through: date(2026, 12, 31),
            accounts: prod_accounts.clone(),
            units: vec![USD_UNIT],
            opening_balances: open_prod,
            closing_balances: close_prod,
            net_income_by_unit: ni_map.clone(),
            equity_movements: prod_movs,
        })
        .expect("production equity roll-forward must succeed");

        let ref_rf = oracle_equity_roll_forward(&OracleEquityRollForwardInput {
            effective_from: date(2026, 1, 1),
            effective_through: date(2026, 12, 31),
            accounts: ref_accounts.clone(),
            units: vec![USD_UNIT],
            opening_balances: open_ref,
            closing_balances: close_ref,
            net_income_by_unit: ni_map,
            movements: ref_movs,
        })
        .expect("reference equity roll-forward must succeed");

        let p = &prod_rf.units[0];
        let o = &ref_rf[0];
        assert_eq!(
            p.opening_contributed_equity, o.opening_contributed_equity,
            "seed {seed}"
        );
        assert_eq!(
            p.opening_unclosed_earnings, o.opening_unclosed_earnings,
            "seed {seed}"
        );
        assert_eq!(
            p.opening_total_equity, o.opening_total_equity,
            "seed {seed}"
        );
        assert_eq!(
            p.prior_period_adjustments, o.prior_period_adjustments,
            "seed {seed}"
        );
        assert_eq!(
            p.opening_equity_as_adjusted, o.opening_equity_as_adjusted,
            "seed {seed}"
        );
        assert_eq!(p.net_income, o.net_income, "seed {seed}");
        assert_eq!(p.issuances, o.issuances, "seed {seed}");
        assert_eq!(p.distributions, o.distributions, "seed {seed}");
        assert_eq!(
            p.other_equity_movements, o.other_equity_movements,
            "seed {seed}"
        );
        assert_eq!(
            p.closing_transfers_net, o.closing_transfers_net,
            "seed {seed}"
        );
        assert_eq!(p.net_equity_change, o.net_equity_change, "seed {seed}");
        assert_eq!(
            p.closing_contributed_equity, o.closing_contributed_equity,
            "seed {seed}"
        );
        assert_eq!(
            p.closing_unclosed_earnings, o.closing_unclosed_earnings,
            "seed {seed}"
        );
        assert_eq!(
            p.closing_total_equity, o.closing_total_equity,
            "seed {seed}"
        );
        assert_eq!(
            p.equity_tie_out_residual, o.equity_tie_out_residual,
            "seed {seed}"
        );
    }
}

/// Differential campaign: generated groups (single-sub, sibling-subs, tiered
/// chains, all 9 rounding laws, profit & loss, goodwill & PP&E step-up, IC
/// pairs with FX difference legs, translated foreign subsidiaries, and equity
/// roll-forwards) agree with the independent `fa-reference` limb oracle.
#[test]
fn generated_groups_match_the_reference_oracle() {
    for seed in 1..=64u64 {
        let group = GeneratedGroup::generate(seed);
        let summary = compare_group(&group, NciMutant::None);
        if summary.first_difference.is_some() {
            let shrunk = shrink_failing_group(&group, NciMutant::None);
            let shrunk_summary = compare_group(&shrunk, NciMutant::None);
            panic!(
                "differential mismatch between production consolidation and fa-reference: {}",
                format_failure_log(&summary, &shrunk, &shrunk_summary)
            );
        }
    }

    compare_translated_foreign_groups();
    compare_generated_equity_roll_forwards();
}

/// Discrimination test (bead `fa-r8zg.28`): mutating production NCI allocation
/// — both (1) swapping parent and NCI shares, and (2) failing to allocate
/// subsidiary losses to NCI — must be caught by the differential campaign and
/// shrunk to a minimal counterexample with full diagnostic logging.
#[test]
fn planted_nci_allocation_mutant_is_caught() {
    // 1. Mutant A: parent and NCI shares swapped.
    let mut swap_caught = None;
    for seed in 1..=32u64 {
        let group = GeneratedGroup::generate(seed);
        let summary = compare_group(&group, NciMutant::SwapParentAndNci);
        if summary.first_difference.is_some() {
            let shrunk = shrink_failing_group(&group, NciMutant::SwapParentAndNci);
            let shrunk_summary = compare_group(&shrunk, NciMutant::SwapParentAndNci);
            let log = format_failure_log(&summary, &shrunk, &shrunk_summary);
            assert_eq!(
                shrunk.subs.len(),
                1,
                "expected minimal single-sub shrink: {log}"
            );
            assert!(
                shrunk.ic_ar_ap.is_none() && shrunk.ic_rev_exp.is_none(),
                "expected shrinker to drop irrelevant IC pairs: {log}"
            );
            assert!(
                log.contains("non_controlling_interest_equity")
                    || log.contains("controlling_net_income"),
                "expected NCI/controlling difference in log: {log}"
            );
            swap_caught = Some(log);
            break;
        }
    }
    assert!(
        swap_caught.is_some(),
        "SwapParentAndNci mutant escaped the differential campaign!"
    );

    // 2. Mutant B: subsidiary loss not allocated to NCI (must pass on profitable
    //    only groups and fail on loss-making partly-owned subsidiaries).
    let mut loss_caught = None;
    for seed in 1..=32u64 {
        let group = GeneratedGroup::generate(seed);
        let summary = compare_group(&group, NciMutant::DropLossAllocation);
        if summary.first_difference.is_some() {
            let shrunk = shrink_failing_group(&group, NciMutant::DropLossAllocation);
            let shrunk_summary = compare_group(&shrunk, NciMutant::DropLossAllocation);
            let log = format_failure_log(&summary, &shrunk, &shrunk_summary);
            assert_eq!(
                shrunk.subs.len(),
                1,
                "expected minimal single-sub shrink: {log}"
            );
            assert!(
                shrunk.subs[0].revenue < shrunk.subs[0].expense,
                "expected shrunk counterexample to remain a loss-making subsidiary: {log}"
            );
            assert!(
                shrunk.subs[0].ownership_bps < 10_000,
                "expected shrunk counterexample to remain partly owned: {log}"
            );
            assert!(
                log.contains("non_controlling_interest_equity")
                    || log.contains("controlling_net_income"),
                "expected NCI/controlling difference in log: {log}"
            );
            loss_caught = Some(log);
            break;
        }
    }
    assert!(
        loss_caught.is_some(),
        "DropLossAllocation mutant escaped the differential campaign!"
    );
}
