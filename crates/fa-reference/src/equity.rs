//! Independent reference oracle for the Statement of Changes in Equity
//! (Equity Roll-Forward, plan §12.1, ASC 505 / ASC 250 / IAS 1; bead
//! `fa-r8zg.28`).
//!
//! Computes both:
//! 1. **By-component roll-forward**:
//!    `opening + prior_period_adjustment + net_income + contributions - distributions_paid + oci + other_movements + closing_transfers = closing`
//!    for every equity component (`ContributedCapital`, `RetainedEarnings`,
//!    `Aoci`, `OtherEquity`) and in total (with total `closing_transfers == 0`).
//! 2. **Statement-unit roll-forward** matching FrankenAccounting's
//!    `EquityRollForwardUnit` sign convention (credit-normal, where
//!    distributions are signed `credits - debits <= 0`).
//!
//! Boundary: `std`, `fa-time`, and `crate::Int` unbounded limb arithmetic only.
//! Zero imports from `fa-money`, `fa-model`, `fa-statements`, or `fa`.

use std::collections::{BTreeMap, BTreeSet};

use fa_time::DateDay;

use crate::Int;

/// Account classification for the equity roll-forward oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EquityAccountKind {
    Asset = 1,
    Liability = 2,
    Equity = 3,
    Revenue = 4,
    Expense = 5,
}

/// Logical equity component for component-by-component roll-forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EquityComponent {
    ContributedCapital,
    RetainedEarnings,
    Aoci,
    OtherEquity,
}

/// Account metadata for the equity roll-forward oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityAccount {
    pub id: u128,
    pub code: String,
    pub kind: EquityAccountKind,
    /// Equity component when `kind == Equity` (nominal Revenue/Expense accounts
    /// roll into `RetainedEarnings` via unclosed earnings).
    pub component: EquityComponent,
}

/// Opening or closing account balance for one `(account_id, unit_id)` cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityBalance {
    pub account_id: u128,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

/// Movement category within `[effective_from, effective_through]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleEquityMovementKind {
    /// Contributions / share issuances.
    Contribution,
    /// Distributions / dividends declared or paid.
    Distribution,
    /// Other Comprehensive Income (e.g., CTA / unrealized AFS gains).
    Oci,
    /// Other direct equity movements outside contributions, distributions, OCI, and PPA.
    OtherEquity,
    /// Prior-period adjustment (ASC 250 / IAS 8).
    PriorPeriodAdjustment,
    /// Closing entry transferring unclosed nominal earnings into Retained Earnings.
    ClosingTransfer,
}

/// One posted equity (or Closing-entry nominal) leg during the period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityMovement {
    pub account_id: u128,
    pub unit_id: u32,
    pub effective_day: DateDay,
    pub kind: OracleEquityMovementKind,
    pub debits: i128,
    pub credits: i128,
}

/// Complete input to [`evaluate_equity_roll_forward`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityRollForwardInput {
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub accounts: Vec<OracleEquityAccount>,
    pub units: Vec<u32>,
    pub opening_balances: Vec<OracleEquityBalance>,
    pub closing_balances: Vec<OracleEquityBalance>,
    pub net_income_by_unit: BTreeMap<u32, i128>,
    pub movements: Vec<OracleEquityMovement>,
}

/// Component-level roll-forward verifying:
/// `opening + prior_period_adjustment + net_income + contributions - distributions_paid + oci + other_movements + closing_transfers == closing`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleComponentRollForward {
    pub component: EquityComponent,
    pub opening: i128,
    pub prior_period_adjustment: i128,
    pub net_income: i128,
    pub contributions: i128,
    /// Positive outflow subtracted in the roll-forward identity (`-distributions_credit_normal`).
    pub distributions_paid: i128,
    pub oci: i128,
    pub other_movements: i128,
    pub closing_transfers: i128,
    pub closing: i128,
    pub residual: i128,
}

/// Per-unit roll-forward result (both statement-aligned credit-normal totals
/// and by-component schedules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEquityRollForwardUnit {
    pub unit_id: u32,
    pub opening_contributed_equity: i128,
    pub opening_unclosed_earnings: i128,
    pub opening_total_equity: i128,
    pub prior_period_adjustments: i128,
    pub opening_equity_as_adjusted: i128,
    pub net_income: i128,
    pub issuances: i128,
    /// Credit-normal signed distributions (`credits - debits`, typically `<= 0`).
    pub distributions: i128,
    /// OCI credit-normal change (also included in `other_equity_movements` for
    /// statement parity with `fa_statements::EquityRollForwardUnit`).
    pub oci: i128,
    /// Combined `oci + direct other equity` (matches `fa_statements`'s
    /// `other_equity_movements` bucket).
    pub other_equity_movements: i128,
    pub closing_transfers_net: i128,
    pub net_equity_change: i128,
    pub closing_contributed_equity: i128,
    pub closing_unclosed_earnings: i128,
    pub closing_total_equity: i128,
    pub equity_tie_out_residual: i128,
    pub components: Vec<OracleComponentRollForward>,
}

fn int_to_i128(v: &Int, what: &str) -> Result<i128, String> {
    v.to_i128()
        .ok_or_else(|| format!("{what}: overflowed i128"))
}

/// Credit-normal stock at one date: per unit, the equity accounts and the
/// unclosed revenue and expense accounts; then the same credits per component.
type EquityStock = (
    BTreeMap<u32, (Int, Int)>,
    BTreeMap<(u32, EquityComponent), Int>,
);

/// Independent naive equity roll-forward oracle using pure `Int` limb arithmetic.
pub fn evaluate_equity_roll_forward(
    input: &OracleEquityRollForwardInput,
) -> Result<Vec<OracleEquityRollForwardUnit>, String> {
    if input.effective_from > input.effective_through {
        return Err("effective_from must be <= effective_through".into());
    }
    if input.units.is_empty() {
        return Err("equity roll-forward requires at least one unit".into());
    }
    let mut units = input.units.clone();
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err("duplicate unit in equity roll-forward".into());
    }
    let unit_set: BTreeSet<u32> = units.iter().copied().collect();

    let accounts: BTreeMap<u128, &OracleEquityAccount> =
        input.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != input.accounts.len() {
        return Err("duplicate account in equity roll-forward".into());
    }

    let fold_stock = |rows: &[OracleEquityBalance], which: &str| -> Result<EquityStock, String> {
        let mut totals: BTreeMap<u32, (Int, Int)> = units
            .iter()
            .map(|&u| (u, (Int::zero(), Int::zero())))
            .collect();
        let mut by_comp: BTreeMap<(u32, EquityComponent), Int> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for b in rows {
            let acct = accounts
                .get(&b.account_id)
                .ok_or_else(|| format!("{which}: unknown account {}", b.account_id))?;
            if !unit_set.contains(&b.unit_id) {
                return Err(format!("{which}: undeclared unit {}", b.unit_id));
            }
            if b.debits < 0 || b.credits < 0 {
                return Err(format!("{which}: negative debit or credit"));
            }
            if !seen.insert((b.account_id, b.unit_id)) {
                return Err(format!("{which}: duplicate balance cell"));
            }
            let credit_val = Int::from_i128(b.credits).sub(&Int::from_i128(b.debits));
            match acct.kind {
                EquityAccountKind::Equity => {
                    let pair = totals.get_mut(&b.unit_id).unwrap();
                    pair.0 = pair.0.add(&credit_val);
                    let c = by_comp
                        .entry((b.unit_id, acct.component))
                        .or_insert_with(Int::zero);
                    *c = c.add(&credit_val);
                }
                EquityAccountKind::Revenue | EquityAccountKind::Expense => {
                    let pair = totals.get_mut(&b.unit_id).unwrap();
                    pair.1 = pair.1.add(&credit_val);
                    let c = by_comp
                        .entry((b.unit_id, EquityComponent::RetainedEarnings))
                        .or_insert_with(Int::zero);
                    *c = c.add(&credit_val);
                }
                EquityAccountKind::Asset | EquityAccountKind::Liability => {}
            }
        }
        Ok((totals, by_comp))
    };

    let (open_totals, open_by_comp) = fold_stock(&input.opening_balances, "opening")?;
    let (close_totals, close_by_comp) = fold_stock(&input.closing_balances, "closing")?;

    let mut unit_movs: BTreeMap<(u32, OracleEquityMovementKind), Int> = BTreeMap::new();
    let mut comp_movs: BTreeMap<(u32, EquityComponent, OracleEquityMovementKind), Int> =
        BTreeMap::new();

    for m in &input.movements {
        let acct = accounts
            .get(&m.account_id)
            .ok_or_else(|| format!("movement references unknown account {}", m.account_id))?;
        if !unit_set.contains(&m.unit_id) {
            return Err(format!("movement references undeclared unit {}", m.unit_id));
        }
        if m.effective_day < input.effective_from || m.effective_day > input.effective_through {
            return Err("movement effective_day outside period bounds".into());
        }
        if m.debits < 0 || m.credits < 0 || (m.debits > 0) == (m.credits > 0) {
            return Err("movement must carry exactly one positive side".into());
        }
        let target_comp = match (m.kind, acct.kind) {
            (OracleEquityMovementKind::ClosingTransfer, EquityAccountKind::Equity) => {
                acct.component
            }
            (
                OracleEquityMovementKind::ClosingTransfer,
                EquityAccountKind::Revenue | EquityAccountKind::Expense,
            ) => EquityComponent::RetainedEarnings,
            (OracleEquityMovementKind::ClosingTransfer, _) => {
                return Err("ClosingTransfer must target Equity, Revenue, or Expense".into());
            }
            (_, EquityAccountKind::Equity) => acct.component,
            _ => return Err("non-closing equity movement must target an Equity account".into()),
        };
        let credit_delta = Int::from_i128(m.credits).sub(&Int::from_i128(m.debits));
        let u_slot = unit_movs
            .entry((m.unit_id, m.kind))
            .or_insert_with(Int::zero);
        *u_slot = u_slot.add(&credit_delta);
        let c_slot = comp_movs
            .entry((m.unit_id, target_comp, m.kind))
            .or_insert_with(Int::zero);
        *c_slot = c_slot.add(&credit_delta);
    }

    let all_components = [
        EquityComponent::ContributedCapital,
        EquityComponent::RetainedEarnings,
        EquityComponent::Aoci,
        EquityComponent::OtherEquity,
    ];

    let mut results = Vec::with_capacity(units.len());
    for &unit_id in &units {
        let (open_contrib, open_unclosed) = &open_totals[&unit_id];
        let open_total = open_contrib.add(open_unclosed);
        let (close_contrib, close_unclosed) = &close_totals[&unit_id];
        let close_total = close_contrib.add(close_unclosed);

        let get_u = |k: OracleEquityMovementKind| -> Int {
            unit_movs
                .get(&(unit_id, k))
                .cloned()
                .unwrap_or_else(Int::zero)
        };
        let ppa = get_u(OracleEquityMovementKind::PriorPeriodAdjustment);
        let issuances = get_u(OracleEquityMovementKind::Contribution);
        let distributions = get_u(OracleEquityMovementKind::Distribution);
        let oci = get_u(OracleEquityMovementKind::Oci);
        let other_direct = get_u(OracleEquityMovementKind::OtherEquity);
        let other_equity_movements = oci.add(&other_direct);
        let closing_transfers_net = get_u(OracleEquityMovementKind::ClosingTransfer);
        if !closing_transfers_net.is_zero() {
            return Err(format!(
                "closing_transfers_net for unit {unit_id} must be zero, got {}",
                int_to_i128(&closing_transfers_net, "closing_transfers_net")?
            ));
        }

        let net_income =
            Int::from_i128(input.net_income_by_unit.get(&unit_id).copied().unwrap_or(0));
        let open_adjusted = open_total.add(&ppa);
        let net_change = ppa
            .add(&net_income)
            .add(&issuances)
            .add(&distributions)
            .add(&other_equity_movements);
        let residual = open_total.add(&net_change).sub(&close_total);
        if !residual.is_zero() {
            return Err(format!(
                "equity roll-forward tie-out failed for unit {unit_id}: residual {}",
                int_to_i128(&residual, "equity_tie_out_residual")?
            ));
        }

        let mut comp_rows = Vec::with_capacity(all_components.len());
        for comp in all_components {
            let get_c = |k: OracleEquityMovementKind| -> Int {
                comp_movs
                    .get(&(unit_id, comp, k))
                    .cloned()
                    .unwrap_or_else(Int::zero)
            };
            let c_open = open_by_comp
                .get(&(unit_id, comp))
                .cloned()
                .unwrap_or_else(Int::zero);
            let c_close = close_by_comp
                .get(&(unit_id, comp))
                .cloned()
                .unwrap_or_else(Int::zero);
            let c_ppa = get_c(OracleEquityMovementKind::PriorPeriodAdjustment);
            let c_ni = if comp == EquityComponent::RetainedEarnings {
                net_income.clone()
            } else {
                Int::zero()
            };
            let c_contrib = get_c(OracleEquityMovementKind::Contribution);
            let c_dist_credit = get_c(OracleEquityMovementKind::Distribution);
            let c_dist_paid = c_dist_credit.negated();
            let c_oci = get_c(OracleEquityMovementKind::Oci);
            let c_other = get_c(OracleEquityMovementKind::OtherEquity);
            let c_close_tr = get_c(OracleEquityMovementKind::ClosingTransfer);

            // opening + ppa + net_income + contributions - distributions_paid + oci + other + closing_transfers == closing
            let c_expected = c_open
                .add(&c_ppa)
                .add(&c_ni)
                .add(&c_contrib)
                .sub(&c_dist_paid)
                .add(&c_oci)
                .add(&c_other)
                .add(&c_close_tr);
            let c_res = c_expected.sub(&c_close);
            if !c_res.is_zero() {
                return Err(format!(
                    "component {comp:?} roll-forward tie-out failed for unit {unit_id}: residual {}",
                    int_to_i128(&c_res, "component_residual")?
                ));
            }
            comp_rows.push(OracleComponentRollForward {
                component: comp,
                opening: int_to_i128(&c_open, "comp_open")?,
                prior_period_adjustment: int_to_i128(&c_ppa, "comp_ppa")?,
                net_income: int_to_i128(&c_ni, "comp_ni")?,
                contributions: int_to_i128(&c_contrib, "comp_contrib")?,
                distributions_paid: int_to_i128(&c_dist_paid, "comp_dist_paid")?,
                oci: int_to_i128(&c_oci, "comp_oci")?,
                other_movements: int_to_i128(&c_other, "comp_other")?,
                closing_transfers: int_to_i128(&c_close_tr, "comp_close_tr")?,
                closing: int_to_i128(&c_close, "comp_close")?,
                residual: 0,
            });
        }

        results.push(OracleEquityRollForwardUnit {
            unit_id,
            opening_contributed_equity: int_to_i128(open_contrib, "opening_contributed")?,
            opening_unclosed_earnings: int_to_i128(open_unclosed, "opening_unclosed")?,
            opening_total_equity: int_to_i128(&open_total, "opening_total")?,
            prior_period_adjustments: int_to_i128(&ppa, "ppa")?,
            opening_equity_as_adjusted: int_to_i128(&open_adjusted, "opening_as_adjusted")?,
            net_income: int_to_i128(&net_income, "net_income")?,
            issuances: int_to_i128(&issuances, "issuances")?,
            distributions: int_to_i128(&distributions, "distributions")?,
            oci: int_to_i128(&oci, "oci")?,
            other_equity_movements: int_to_i128(&other_equity_movements, "other_equity")?,
            closing_transfers_net: 0,
            net_equity_change: int_to_i128(&net_change, "net_equity_change")?,
            closing_contributed_equity: int_to_i128(close_contrib, "closing_contributed")?,
            closing_unclosed_earnings: int_to_i128(close_unclosed, "closing_unclosed")?,
            closing_total_equity: int_to_i128(&close_total, "closing_total")?,
            equity_tie_out_residual: 0,
            components: comp_rows,
        });
    }

    Ok(results)
}

#[cfg(test)]
fn d(year: i32, month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(year, month, day).unwrap()
}

/// Hand-worked equity roll-forward vectors (ASC 505 / ASC 250 / IAS 1,
/// plan §12.1; bead `fa-r8zg.28`) verifying per-component and total identity:
/// `opening + income + contributions - distributions_paid + oci + prior_period_adjustment = closing`.
#[test]
fn hand_worked_roll_forward_vectors_match() {
    let accounts = vec![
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

    // -----------------------------------------------------------------------
    // Vector A: Full-component year with PPA, Net Income, Issuance, Dividend,
    // OCI (CTA), and Year-End Closing Transfer into Retained Earnings.
    // Opening: CommonStock 100_000, RetainedEarnings 25_000, AOCI 2_000 -> Total 127_000.
    // Movements:
    //   - Prior-period adjustment (ASC 250): DR RetainedEarnings 3_000 -> -3_000.
    //     Opening as adjusted = 127_000 - 3_000 = 124_000.
    //   - Net Income (Rev 50_000 - Exp 32_000): +18_000.
    //   - Share issuance (contribution): CR CommonStock 15_000 -> +15_000.
    //   - Dividend distribution: DR RetainedEarnings 6_000 -> distributions = -6_000 (paid = +6_000).
    //   - OCI (FX translation CTA): CR AOCI 1_500 -> +1_500.
    //   - Year-end Closing transfer: DR Rev 50_000, CR Exp 32_000, CR RE 18_000 (net = 0).
    // Hand work by component:
    //   - ContributedCapital: 100_000 + 15_000 = 115_000.
    //   - RetainedEarnings: 25_000 - 3_000 + 18_000 - 6_000 = 34_000 (unclosed = 0 after closing).
    //   - AOCI: 2_000 + 1_500 = 3_500.
    //   - Total Closing Equity: 115_000 + 34_000 + 3_500 = 152_500.
    //   - Check total: 127_000 + (-3_000 + 18_000 + 15_000 - 6_000 + 1_500 = +25_500) = 152_500.
    // -----------------------------------------------------------------------
    let mut ni = BTreeMap::new();
    ni.insert(1u32, 18_000i128);
    let out = evaluate_equity_roll_forward(&OracleEquityRollForwardInput {
        effective_from: d(2026, 1, 1),
        effective_through: d(2026, 12, 31),
        accounts: accounts.clone(),
        units: vec![1],
        opening_balances: vec![
            OracleEquityBalance {
                account_id: 3000,
                unit_id: 1,
                debits: 0,
                credits: 100_000,
            },
            OracleEquityBalance {
                account_id: 3100,
                unit_id: 1,
                debits: 0,
                credits: 25_000,
            },
            OracleEquityBalance {
                account_id: 3300,
                unit_id: 1,
                debits: 0,
                credits: 2_000,
            },
        ],
        closing_balances: vec![
            OracleEquityBalance {
                account_id: 3000,
                unit_id: 1,
                debits: 0,
                credits: 115_000,
            },
            OracleEquityBalance {
                account_id: 3100,
                unit_id: 1,
                debits: 9_000,
                credits: 43_000,
            },
            OracleEquityBalance {
                account_id: 3300,
                unit_id: 1,
                debits: 0,
                credits: 3_500,
            },
            OracleEquityBalance {
                account_id: 4000,
                unit_id: 1,
                debits: 50_000,
                credits: 50_000,
            },
            OracleEquityBalance {
                account_id: 5000,
                unit_id: 1,
                debits: 32_000,
                credits: 32_000,
            },
        ],
        net_income_by_unit: ni,
        movements: vec![
            OracleEquityMovement {
                account_id: 3100,
                unit_id: 1,
                effective_day: d(2026, 1, 1),
                kind: OracleEquityMovementKind::PriorPeriodAdjustment,
                debits: 3_000,
                credits: 0,
            },
            OracleEquityMovement {
                account_id: 3000,
                unit_id: 1,
                effective_day: d(2026, 3, 15),
                kind: OracleEquityMovementKind::Contribution,
                debits: 0,
                credits: 15_000,
            },
            OracleEquityMovement {
                account_id: 3100,
                unit_id: 1,
                effective_day: d(2026, 9, 30),
                kind: OracleEquityMovementKind::Distribution,
                debits: 6_000,
                credits: 0,
            },
            OracleEquityMovement {
                account_id: 3300,
                unit_id: 1,
                effective_day: d(2026, 12, 31),
                kind: OracleEquityMovementKind::Oci,
                debits: 0,
                credits: 1_500,
            },
            OracleEquityMovement {
                account_id: 4000,
                unit_id: 1,
                effective_day: d(2026, 12, 31),
                kind: OracleEquityMovementKind::ClosingTransfer,
                debits: 50_000,
                credits: 0,
            },
            OracleEquityMovement {
                account_id: 5000,
                unit_id: 1,
                effective_day: d(2026, 12, 31),
                kind: OracleEquityMovementKind::ClosingTransfer,
                debits: 0,
                credits: 32_000,
            },
            OracleEquityMovement {
                account_id: 3100,
                unit_id: 1,
                effective_day: d(2026, 12, 31),
                kind: OracleEquityMovementKind::ClosingTransfer,
                debits: 0,
                credits: 18_000,
            },
        ],
    })
    .expect("Vector A roll-forward");

    assert_eq!(out.len(), 1);
    let u = &out[0];
    assert_eq!(u.opening_total_equity, 127_000);
    assert_eq!(u.prior_period_adjustments, -3_000);
    assert_eq!(u.opening_equity_as_adjusted, 124_000);
    assert_eq!(u.net_income, 18_000);
    assert_eq!(u.issuances, 15_000);
    assert_eq!(u.distributions, -6_000);
    assert_eq!(u.oci, 1_500);
    assert_eq!(u.other_equity_movements, 1_500);
    assert_eq!(u.closing_transfers_net, 0);
    assert_eq!(u.net_equity_change, 25_500);
    assert_eq!(u.closing_contributed_equity, 152_500);
    assert_eq!(u.closing_unclosed_earnings, 0);
    assert_eq!(u.closing_total_equity, 152_500);
    assert_eq!(u.equity_tie_out_residual, 0);

    let comp = |c: EquityComponent| u.components.iter().find(|r| r.component == c).unwrap();
    assert_eq!(comp(EquityComponent::ContributedCapital).closing, 115_000);
    assert_eq!(
        comp(EquityComponent::RetainedEarnings).distributions_paid,
        6_000
    );
    assert_eq!(comp(EquityComponent::RetainedEarnings).closing, 34_000);
    assert_eq!(comp(EquityComponent::Aoci).oci, 1_500);
    assert_eq!(comp(EquityComponent::Aoci).closing, 3_500);

    // -----------------------------------------------------------------------
    // Vector B: Unclosed loss period with negative OCI and positive PPA
    // Opening: CommonStock 50_000, unclosed prior NI 4_000 -> Total 54_000.
    // Movements: PPA +2_000 (CR RE), Net Loss -9_000, OCI -500 (DR AOCI).
    // Closing: CommonStock 50_000, RE 2_000, AOCI -500, unclosed earnings -5_000 -> Total 46_500.
    // Check: 54_000 + 2_000 - 9_000 - 500 = 46_500.
    // -----------------------------------------------------------------------
    let mut ni_b = BTreeMap::new();
    ni_b.insert(1u32, -9_000i128);
    let out_b = evaluate_equity_roll_forward(&OracleEquityRollForwardInput {
        effective_from: d(2026, 1, 1),
        effective_through: d(2026, 3, 31),
        accounts: accounts.clone(),
        units: vec![1],
        opening_balances: vec![
            OracleEquityBalance {
                account_id: 3000,
                unit_id: 1,
                debits: 0,
                credits: 50_000,
            },
            OracleEquityBalance {
                account_id: 4000,
                unit_id: 1,
                debits: 0,
                credits: 4_000,
            },
        ],
        closing_balances: vec![
            OracleEquityBalance {
                account_id: 3000,
                unit_id: 1,
                debits: 0,
                credits: 50_000,
            },
            OracleEquityBalance {
                account_id: 3100,
                unit_id: 1,
                debits: 0,
                credits: 2_000,
            },
            OracleEquityBalance {
                account_id: 3300,
                unit_id: 1,
                debits: 500,
                credits: 0,
            },
            OracleEquityBalance {
                account_id: 4000,
                unit_id: 1,
                debits: 0,
                credits: 4_000,
            },
            OracleEquityBalance {
                account_id: 5000,
                unit_id: 1,
                debits: 9_000,
                credits: 0,
            },
        ],
        net_income_by_unit: ni_b,
        movements: vec![
            OracleEquityMovement {
                account_id: 3100,
                unit_id: 1,
                effective_day: d(2026, 1, 15),
                kind: OracleEquityMovementKind::PriorPeriodAdjustment,
                debits: 0,
                credits: 2_000,
            },
            OracleEquityMovement {
                account_id: 3300,
                unit_id: 1,
                effective_day: d(2026, 3, 31),
                kind: OracleEquityMovementKind::Oci,
                debits: 500,
                credits: 0,
            },
        ],
    })
    .expect("Vector B unclosed loss roll-forward");
    assert_eq!(out_b[0].opening_total_equity, 54_000);
    assert_eq!(out_b[0].opening_equity_as_adjusted, 56_000);
    assert_eq!(out_b[0].net_income, -9_000);
    assert_eq!(out_b[0].net_equity_change, -7_500);
    assert_eq!(out_b[0].closing_total_equity, 46_500);
    assert_eq!(out_b[0].closing_unclosed_earnings, -5_000);

    // Planted negative: unbalanced closing transfer is rejected.
    let err = evaluate_equity_roll_forward(&OracleEquityRollForwardInput {
        effective_from: d(2026, 1, 1),
        effective_through: d(2026, 12, 31),
        accounts,
        units: vec![1],
        opening_balances: vec![],
        closing_balances: vec![],
        net_income_by_unit: BTreeMap::new(),
        movements: vec![OracleEquityMovement {
            account_id: 3100,
            unit_id: 1,
            effective_day: d(2026, 12, 31),
            kind: OracleEquityMovementKind::ClosingTransfer,
            debits: 0,
            credits: 100,
        }],
    })
    .unwrap_err();
    assert!(
        err.contains("closing_transfers_net"),
        "unexpected err: {err}"
    );
}
