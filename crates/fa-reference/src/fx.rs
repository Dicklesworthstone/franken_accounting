//! Independent reference oracle for multi-currency FX valuation, residual
//! bounds, realized FX paired conversion postings, and functional-value
//! register folds (plan §5.2, §5.3, §6.4; bead `fa-s3c`; `FA-INV-01.base`,
//! `FA-INV-01.base-residual`, `FA-INV-01.realized-fx`,
//! `FA-INV-04.functional-fold`).
//!
//! Boundary: `std` and `crate::Int` limb arithmetic only — no `fa-money`,
//! no `fa-model`, no substrate.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Int, Side};

/// Rate quote in the reference oracle: `rate_num / rate_den` base units per
/// quote (foreign) unit, with explicit unit scales and rounding law name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleRateQuote {
    pub quote_unit: u32,
    pub quote_scale: u8,
    pub rate_num: u128,
    pub rate_den: u128,
    pub rounding_law: String,
}

/// Input leg to the reference FX valuation oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleFxLeg {
    pub side: Side,
    pub account: u128,
    pub unit: u32,
    pub mantissa: i128,
    pub entity: Option<String>,
}

/// Output of the reference FX valuation oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleValuation {
    pub base_mantissas: Vec<i128>,
    pub base_debits: i128,
    pub base_credits: i128,
    /// `(leg_ordinal, absorbed_base_mantissa)` if a rounding residual was absorbed.
    pub residual: Option<(u16, i128)>,
}

/// Valued leg for realized FX and functional fold checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleRealizedLeg {
    pub side: Side,
    pub account: u128,
    pub unit: u32,
    pub mantissa: i128,
    pub base_unit: u32,
    pub base_mantissa: i128,
    pub entity: Option<String>,
}

/// Committed entry for the functional-value register fold oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleFunctionalEntry {
    pub period: String,
    pub is_pending: bool,
    pub is_resolved: bool,
    pub legs: Vec<OracleRealizedLeg>,
}

/// A fully-valued final-state projection is malformed or exceeds the stock
/// gross capacity. This oracle does not decide period law or FX admissibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleCapacityError {
    InvalidLeg {
        entry: usize,
        leg: usize,
    },
    Exceeded {
        entry: usize,
        account: u128,
        unit: u32,
        functional: bool,
        pending: bool,
        side: Side,
    },
}

/// Independent native/functional capacity admission for a fully-valued final
/// state. Each account/unit's four nonnegative stock columns must fit i128;
/// periods and entities are subsets, and arbitrary cross-account report totals
/// are outside this law. Resolved holds are excluded before any addition.
///
/// Sums use the oracle's unbounded limbs, never the production checked-i128
/// implementation. Callers supply the final migration-visible projection and
/// resolution state; this function does not infer either from engine output.
pub fn admit_register_capacity(
    entries: &[OracleFunctionalEntry],
    base_unit: u32,
) -> Result<(), OracleCapacityError> {
    let mut sums: BTreeMap<(u128, u32, bool, bool, bool), Int> = BTreeMap::new();
    for (entry_index, entry) in entries.iter().enumerate() {
        if entry.is_pending && entry.is_resolved {
            continue;
        }
        for (leg_index, leg) in entry.legs.iter().enumerate() {
            if leg.mantissa < 0
                || leg.base_mantissa < 0
                || leg.base_unit != base_unit
                || (leg.unit == base_unit && leg.mantissa != leg.base_mantissa)
            {
                return Err(OracleCapacityError::InvalidLeg {
                    entry: entry_index,
                    leg: leg_index,
                });
            }
            for (unit, functional, amount) in [
                (leg.unit, false, leg.mantissa),
                (base_unit, true, leg.base_mantissa),
            ] {
                let sum = sums
                    .entry((
                        leg.account,
                        unit,
                        functional,
                        entry.is_pending,
                        leg.side == Side::Credit,
                    ))
                    .or_insert_with(Int::zero);
                *sum = sum.add(&Int::from_i128(amount));
                if sum.to_i128().is_none() {
                    return Err(OracleCapacityError::Exceeded {
                        entry: entry_index,
                        account: leg.account,
                        unit,
                        functional,
                        pending: entry.is_pending,
                        side: leg.side,
                    });
                }
            }
        }
    }
    Ok(())
}

fn pow10(exp: u8) -> Int {
    let mut out = Int::from_u128(1);
    let ten = Int::from_u128(10);
    for _ in 0..exp {
        out = out.mul(&ten);
    }
    out
}

/// Independent rational conversion using [`Int`] limb arithmetic and the
/// named rounding law (`HalfEven`, `HalfUp`, `HalfDown`, `HalfAwayFromZero`,
/// `HalfTowardZero`, `Ceiling`, `Floor`, `TowardZero`, `AwayFromZero`, `Exact`).
pub fn round_convert(
    mantissa: i128,
    from_scale: u8,
    to_scale: u8,
    rate_num: u128,
    rate_den: u128,
    rounding_law: &str,
) -> Result<i128, String> {
    if mantissa < 0 {
        return Err("negative mantissa is not admissible on a leg".into());
    }
    if rate_num == 0 || rate_den == 0 {
        return Err("rate numerator and denominator must be positive".into());
    }
    let m = Int::from_i128(mantissa);
    let r_num = Int::from_u128(rate_num);
    let r_den = Int::from_u128(rate_den);

    let (num_scale, den_scale) = if to_scale >= from_scale {
        (pow10(to_scale - from_scale), Int::from_u128(1))
    } else {
        (Int::from_u128(1), pow10(from_scale - to_scale))
    };

    let numer = m.mul(&r_num).mul(&num_scale);
    let denom = r_den.mul(&den_scale);
    let (q, rem) = numer
        .div_rem(&denom)
        .ok_or_else(|| "zero denominator in FX conversion".to_string())?;

    if rem.is_zero() {
        return q
            .to_i128()
            .ok_or_else(|| "converted mantissa overflowed i128".to_string());
    }

    let two_rem = rem.mul(&Int::from_u128(2));
    let cmp_half = two_rem.cmp(&denom);
    let one = Int::from_u128(1);

    let increment = match rounding_law {
        "Exact" => return Err("inexact FX conversion under Exact rounding law".into()),
        "TowardZero" | "Floor" => false,
        "AwayFromZero" | "Ceiling" => true,
        "HalfUp" | "HalfAwayFromZero" => cmp_half != core::cmp::Ordering::Less,
        "HalfDown" | "HalfTowardZero" => cmp_half == core::cmp::Ordering::Greater,
        "HalfEven" => match cmp_half {
            core::cmp::Ordering::Less => false,
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Equal => {
                let (_, q_mod_2) = q.div_rem(&Int::from_u128(2)).unwrap();
                !q_mod_2.is_zero()
            }
        },
        other => return Err(format!("unknown rounding law `{other}`")),
    };

    let rounded = if increment { q.add(&one) } else { q };
    rounded
        .to_i128()
        .ok_or_else(|| "rounded mantissa overflowed i128".to_string())
}

/// Independent RemainingCarryingValue relief in native/base minor units
/// (plan §5.7). The final application takes the exact remaining base amount;
/// partial applications round the exact ratio once, under HalfEven.
///
/// Uses this oracle's own unbounded limbs and rounding, never the production
/// amount, rate or carrying implementation. Units and source admissibility
/// belong to the caller; these three inputs describe one current open item.
pub fn remaining_carrying_relief(
    open_native: i128,
    open_base: i128,
    application: i128,
) -> Result<i128, String> {
    if open_native <= 0 || open_base < 0 || application <= 0 || application > open_native {
        return Err("application must be positive and within the nonnegative open item".into());
    }
    if application == open_native {
        return Ok(open_base);
    }
    let numerator = u128::try_from(application).map_err(|_| "invalid application".to_string())?;
    let denominator = u128::try_from(open_native).map_err(|_| "invalid open native".to_string())?;
    round_convert(open_base, 0, 0, numerator, denominator, "HalfEven")
}

/// One same-sided open item after a recorded aggregate closing revaluation.
/// The source account retains `historical_base`; the dedicated valuation leaf
/// holds the signed difference `carrying_base - historical_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleRevaluedCarrying {
    pub native: i128,
    pub historical_base: i128,
    pub carrying_base: i128,
}

/// The two exact remaining-value releases of one foreign application. The
/// signed valuation release reverses the settled item's accumulated unrealized
/// adjustment; gross realized FX still compares cash with historical relief.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleRevaluedRelief {
    pub native: i128,
    pub historical_base: i128,
    pub carrying_base: i128,
    pub valuation: i128,
}

/// Allocate the actual aggregate closing target over a complete, same-sided
/// open-item population. `items` is ordered by the source's immutable
/// `(entry_identity, leg_ordinal)` tuple; that order breaks
/// equal-remainder ties. Each pair is `(open_native, remaining_historical_base)`.
///
/// The registered LargestRemainder law allocates the already HalfEven-rounded
/// total by native weights. It never independently rounds each item and loses
/// the aggregate remainder. Opposing item deltas still require actual recorded
/// pairs even when their aggregate nets to zero; only unchanged allocations
/// are a no-op.
///
/// This oracle uses its own unbounded limbs and allocation implementation. The
/// caller establishes source closure, side, units, chronology and the actual
/// journaled revaluation; this function checks only the exact magnitude law.
pub fn allocate_revalued_carrying(
    target_base: i128,
    items: &[(i128, i128)],
) -> Result<Vec<OracleRevaluedCarrying>, String> {
    if target_base < 0 || items.is_empty() || items.len() > 4096 {
        return Err(
            "revaluation requires a nonnegative target and a bounded open population".into(),
        );
    }
    let mut native_sum = Int::zero();
    let mut historical_sum = Int::zero();
    let mut weights = Vec::with_capacity(items.len());
    for &(native, historical) in items {
        if native <= 0 || historical < 0 {
            return Err(
                "each revalued item needs positive native and nonnegative historical value".into(),
            );
        }
        native_sum = native_sum.add(&Int::from_i128(native));
        historical_sum = historical_sum.add(&Int::from_i128(historical));
        weights.push(u128::try_from(native).map_err(|_| "invalid native allocation weight")?);
    }
    if native_sum.to_i128().is_none() || historical_sum.to_i128().is_none() {
        return Err("the complete same-sided source exceeds its i128 magnitude domain".into());
    }
    let allocated =
        crate::reports::largest_remainder(target_base, &weights).map_err(str::to_owned)?;
    Ok(items
        .iter()
        .zip(allocated)
        .map(
            |(&(native, historical_base), carrying_base)| OracleRevaluedCarrying {
                native,
                historical_base,
                carrying_base,
            },
        )
        .collect())
}

/// Independently release historical cost and total carrying value under
/// RemainingCarryingValue/HalfEven. Their signed difference is the valuation
/// adjustment to release, including negative and zero rounded adjustments.
/// The final application takes both exact remainders. An undo restores these
/// recorded values rather than calling this function at the undo's date.
pub fn remaining_revalued_carrying_relief(
    open: OracleRevaluedCarrying,
    application: i128,
) -> Result<OracleRevaluedRelief, String> {
    let historical_base =
        remaining_carrying_relief(open.native, open.historical_base, application)?;
    let carrying_base = remaining_carrying_relief(open.native, open.carrying_base, application)?;
    let valuation = Int::from_i128(carrying_base)
        .sub(&Int::from_i128(historical_base))
        .to_i128()
        .ok_or("valuation relief exceeds i128")?;
    Ok(OracleRevaluedRelief {
        native: application,
        historical_base,
        carrying_base,
        valuation,
    })
}

/// What one recorded effect on an open item is, for [`undo_item_revaluation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleItemEffectKind {
    /// A PeriodEndItemRevaluation's share of the item.
    Revaluation,
    /// The exact undo of the item revaluation `undoes`.
    RevaluationUndo { undoes: u128 },
    /// Any other effect: an application, a release, or the undo of one.
    Other,
}

/// One recorded effect on an open item: the entry that made it and the
/// item's carrying value right after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleItemEffect {
    pub entry: u128,
    pub kind: OracleItemEffectKind,
    pub after: OracleRevaluedCarrying,
}

/// Why the undo of an item revaluation is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleItemUndoRefusal {
    /// The entry is itself an undo, and an undo is final.
    UndoOfUndo,
    /// The revaluation was undone already.
    AlreadyUndone,
    /// This entry is the latest effect on an item the revaluation valued.
    LaterEffect(u128),
    /// No item records the entry as an item revaluation.
    NotAnItemRevaluation,
}

/// The exact undo of a PeriodEndItemRevaluation (law 9, fa-pen1).
///
/// `items` is each open item's booked state and its recorded effects, oldest
/// first, in the revaluation's item order. A revaluation that was undone
/// leaves an item's live history together with its undo, so the revaluation
/// before it is the latest effect again; an application and its undo both
/// stay. The undo of `target` is admitted only while `target` is the latest
/// live effect on every item it valued. Otherwise the first such item's
/// latest live effect is named. An admitted undo restores each item it valued
/// to the state before it: the previous live effect's, or the booked state.
/// Every other item keeps its state. Dates and period law are not judged
/// here.
///
/// The result is each item's state after the undo, in the order given.
pub fn undo_item_revaluation(
    items: &[(OracleRevaluedCarrying, Vec<OracleItemEffect>)],
    target: u128,
) -> Result<Vec<OracleRevaluedCarrying>, OracleItemUndoRefusal> {
    let undone_in = |effects: &[OracleItemEffect]| -> Vec<u128> {
        effects
            .iter()
            .filter_map(|effect| match effect.kind {
                OracleItemEffectKind::RevaluationUndo { undoes } => Some(undoes),
                _ => None,
            })
            .collect()
    };
    for (_, effects) in items {
        if effects.iter().any(|effect| {
            effect.entry == target
                && matches!(effect.kind, OracleItemEffectKind::RevaluationUndo { .. })
        }) {
            return Err(OracleItemUndoRefusal::UndoOfUndo);
        }
        if undone_in(effects).contains(&target) {
            return Err(OracleItemUndoRefusal::AlreadyUndone);
        }
    }
    let mut valued = false;
    let mut after = Vec::with_capacity(items.len());
    for (booked, effects) in items {
        let undone = undone_in(effects);
        let live: Vec<&OracleItemEffect> = effects
            .iter()
            .filter(|effect| {
                !matches!(effect.kind, OracleItemEffectKind::RevaluationUndo { .. })
                    && !undone.contains(&effect.entry)
            })
            .collect();
        let latest = live.last().map_or(*booked, |effect| effect.after);
        let Some(at) = live.iter().position(|effect| effect.entry == target) else {
            after.push(latest);
            continue;
        };
        if live[at].kind != OracleItemEffectKind::Revaluation {
            return Err(OracleItemUndoRefusal::NotAnItemRevaluation);
        }
        if let Some(later) = live.last().filter(|effect| effect.entry != target) {
            return Err(OracleItemUndoRefusal::LaterEffect(later.entry));
        }
        valued = true;
        after.push(match at.checked_sub(1) {
            Some(before) => live[before].after,
            None => *booked,
        });
    }
    if valued {
        Ok(after)
    } else {
        Err(OracleItemUndoRefusal::NotAnItemRevaluation)
    }
}

/// Independently value an entry's legs per legal entity and foreign unit,
/// checking native balance and absorbing any rounding residual within its
/// entity and within the law's exact bound (`FA-INV-01.base`,
/// `FA-INV-01.base-residual`).
pub fn value_entity_legs(
    legs: &[OracleFxLeg],
    base_unit: u32,
    base_scale: u8,
    rates: &BTreeMap<u32, OracleRateQuote>,
) -> Result<OracleValuation, String> {
    let mut by_entity: BTreeMap<Option<String>, Vec<usize>> = BTreeMap::new();
    for (idx, leg) in legs.iter().enumerate() {
        if leg.mantissa <= 0 {
            return Err(format!("leg {idx} has non-positive mantissa"));
        }
        by_entity.entry(leg.entity.clone()).or_default().push(idx);
    }

    let mut base_mantissas = vec![0i128; legs.len()];
    let mut total_debits = 0i128;
    let mut total_credits = 0i128;
    let mut recorded_residual: Option<(u16, i128)> = None;

    for (entity, indices) in by_entity {
        let mut by_unit: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for &idx in &indices {
            by_unit.entry(legs[idx].unit).or_default().push(idx);
        }

        for (unit, u_indices) in by_unit {
            let mut n_debits = 0i128;
            let mut n_credits = 0i128;
            for &idx in &u_indices {
                match legs[idx].side {
                    Side::Debit => {
                        n_debits = n_debits
                            .checked_add(legs[idx].mantissa)
                            .ok_or_else(|| "native debit overflow".to_string())?;
                    }
                    Side::Credit => {
                        n_credits = n_credits
                            .checked_add(legs[idx].mantissa)
                            .ok_or_else(|| "native credit overflow".to_string())?;
                    }
                }
            }
            if n_debits != n_credits {
                return Err(format!(
                    "native legs in unit {unit} for entity {entity:?} do not balance: {n_debits} != {n_credits}"
                ));
            }

            if unit == base_unit {
                for &idx in &u_indices {
                    base_mantissas[idx] = legs[idx].mantissa;
                }
                total_debits = total_debits
                    .checked_add(n_debits)
                    .ok_or_else(|| "base debit overflow".to_string())?;
                total_credits = total_credits
                    .checked_add(n_credits)
                    .ok_or_else(|| "base credit overflow".to_string())?;
                continue;
            }

            let quote = rates
                .get(&unit)
                .ok_or_else(|| format!("missing rate quote for foreign unit {unit}"))?;
            let mut u_debits = 0i128;
            let mut u_credits = 0i128;
            for &idx in &u_indices {
                let b = round_convert(
                    legs[idx].mantissa,
                    quote.quote_scale,
                    base_scale,
                    quote.rate_num,
                    quote.rate_den,
                    &quote.rounding_law,
                )?;
                base_mantissas[idx] = b;
                match legs[idx].side {
                    Side::Debit => {
                        u_debits = u_debits
                            .checked_add(b)
                            .ok_or_else(|| "base debit overflow".to_string())?;
                    }
                    Side::Credit => {
                        u_credits = u_credits
                            .checked_add(b)
                            .ok_or_else(|| "base credit overflow".to_string())?;
                    }
                }
            }

            let diff = u_debits
                .checked_sub(u_credits)
                .ok_or_else(|| "base diff overflow".to_string())?;
            if diff != 0 {
                let converted = u_indices.len();
                let bound_usize = match quote.rounding_law.as_str() {
                    "Ceiling" | "Floor" | "TowardZero" | "AwayFromZero" => {
                        converted.saturating_sub(1)
                    }
                    _ => converted / 2,
                };
                let bound = i128::try_from(bound_usize).unwrap_or(i128::MAX);
                if diff.abs() > bound {
                    return Err(format!(
                        "residual {} exceeds bound {} under {}",
                        diff, bound, quote.rounding_law
                    ));
                }
                let deficient = if diff > 0 { Side::Credit } else { Side::Debit };
                let target_idx = u_indices
                    .iter()
                    .copied()
                    .filter(|&i| legs[i].side == deficient)
                    .max_by(|a, b| base_mantissas[*a].cmp(&base_mantissas[*b]).then(b.cmp(a)))
                    .ok_or_else(|| {
                        "no converted leg on deficient side to absorb residual".to_string()
                    })?;
                let adj = diff.abs();
                base_mantissas[target_idx] = base_mantissas[target_idx]
                    .checked_add(adj)
                    .ok_or_else(|| "residual absorption overflow".to_string())?;
                match deficient {
                    Side::Debit => {
                        u_debits = u_debits
                            .checked_add(adj)
                            .ok_or_else(|| "base debit overflow".to_string())?;
                    }
                    Side::Credit => {
                        u_credits = u_credits
                            .checked_add(adj)
                            .ok_or_else(|| "base credit overflow".to_string())?;
                    }
                }
                if recorded_residual.is_some() {
                    return Err(
                        "multiple entity/unit partitions produced non-zero residuals".into(),
                    );
                }
                let ord = u16::try_from(target_idx).map_err(|_| "ordinal overflow".to_string())?;
                recorded_residual = Some((ord, adj));
            }
            debug_assert_eq!(u_debits, u_credits);
            total_debits = total_debits
                .checked_add(u_debits)
                .ok_or_else(|| "total base debit overflow".to_string())?;
            total_credits = total_credits
                .checked_add(u_credits)
                .ok_or_else(|| "total base credit overflow".to_string())?;
        }
    }

    Ok(OracleValuation {
        base_mantissas,
        base_debits: total_debits,
        base_credits: total_credits,
        residual: recorded_residual,
    })
}

/// Output of [`value_entry_legs`]: each leg's value, `None` for a quantity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleEntryValuation {
    pub base_mantissas: Vec<Option<i128>>,
    pub base_debits: i128,
    pub base_credits: i128,
    /// `(leg_ordinal, absorbed_base_mantissa)` if a rounding residual was absorbed.
    pub residual: Option<(u16, i128)>,
}

/// Independently value an entry that may also move quantities, such as
/// shares, hours or goods (fa-grdf). A quantity is not money: no rate quotes
/// it, its legs balance natively per entity and carry no value, and the totals
/// and any residual cover the money legs alone, valued as
/// [`value_entity_legs`] values them.
pub fn value_entry_legs(
    legs: &[OracleFxLeg],
    quantities: &BTreeSet<u32>,
    base_unit: u32,
    base_scale: u8,
    rates: &BTreeMap<u32, OracleRateQuote>,
) -> Result<OracleEntryValuation, String> {
    if quantities.contains(&base_unit) {
        return Err(format!("base unit {base_unit} is a quantity"));
    }
    if let Some(unit) = rates.keys().find(|unit| quantities.contains(unit)) {
        return Err(format!(
            "rate quote for unit {unit}, a quantity: no rate values a quantity"
        ));
    }
    let (quantity, money): (Vec<usize>, Vec<usize>) =
        (0..legs.len()).partition(|&idx| quantities.contains(&legs[idx].unit));
    let mut native: BTreeMap<(Option<&str>, u32), (i128, i128)> = BTreeMap::new();
    for &idx in &quantity {
        let leg = &legs[idx];
        if leg.mantissa <= 0 {
            return Err(format!("leg {idx} has non-positive mantissa"));
        }
        let (debits, credits) = native.entry((leg.entity.as_deref(), leg.unit)).or_default();
        let total = match leg.side {
            Side::Debit => debits,
            Side::Credit => credits,
        };
        *total = total
            .checked_add(leg.mantissa)
            .ok_or_else(|| "native quantity overflow".to_string())?;
    }
    if let Some(((entity, unit), (debits, credits))) = native
        .iter()
        .find(|(_, (debits, credits))| debits != credits)
    {
        return Err(format!(
            "native legs in unit {unit} for entity {entity:?} do not balance: {debits} != {credits}"
        ));
    }
    let money_legs: Vec<OracleFxLeg> = money.iter().map(|&idx| legs[idx].clone()).collect();
    let valued = value_entity_legs(&money_legs, base_unit, base_scale, rates)?;
    let mut base_mantissas = vec![None; legs.len()];
    for (&idx, value) in money.iter().zip(valued.base_mantissas) {
        base_mantissas[idx] = Some(value);
    }
    let residual = valued
        .residual
        .map(|(ordinal, amount)| {
            u16::try_from(money[usize::from(ordinal)])
                .map(|ordinal| (ordinal, amount))
                .map_err(|_| "ordinal overflow".to_string())
        })
        .transpose()?;
    Ok(OracleEntryValuation {
        base_mantissas,
        base_debits: valued.base_debits,
        base_credits: valued.base_credits,
        residual,
    })
}

/// Independently verify a realized FX settlement entry under
/// `SettlementCarryingBasis` (`FA-INV-01.realized-fx`, plan §5.2).
///
/// The foreign item is relieved against the conversion account at its carried
/// basis. The consideration at the quoted rate and the realized gain or loss
/// each stand against their own equal and opposite leg on that account. The
/// legs are the complete entry, in any order; nothing else may be posted.
#[allow(clippy::too_many_arguments)]
pub fn verify_realized_fx(
    legs: &[OracleRealizedLeg],
    base_unit: u32,
    base_scale: u8,
    quote_unit: u32,
    quote_scale: u8,
    rate_num: u128,
    rate_den: u128,
    rounding_law: &str,
) -> Result<(), String> {
    let mut native_by_unit: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut base_by_entity: BTreeMap<Option<String>, (i128, i128)> = BTreeMap::new();

    for leg in legs {
        if leg.mantissa <= 0 || leg.base_mantissa < 0 || leg.base_unit != base_unit {
            return Err("invalid leg mantissa or base_unit on realized FX entry".into());
        }
        if leg.unit == base_unit && leg.base_mantissa != leg.mantissa {
            return Err("base_unit leg must have base_mantissa == mantissa".into());
        }
        let u_slot = native_by_unit.entry(leg.unit).or_insert((0, 0));
        let e_slot = base_by_entity.entry(leg.entity.clone()).or_insert((0, 0));
        match leg.side {
            Side::Debit => {
                u_slot.0 = u_slot
                    .0
                    .checked_add(leg.mantissa)
                    .ok_or_else(|| "realized FX native debit overflow".to_string())?;
                e_slot.0 = e_slot
                    .0
                    .checked_add(leg.base_mantissa)
                    .ok_or_else(|| "realized FX base debit overflow".to_string())?;
            }
            Side::Credit => {
                u_slot.1 = u_slot
                    .1
                    .checked_add(leg.mantissa)
                    .ok_or_else(|| "realized FX native credit overflow".to_string())?;
                e_slot.1 = e_slot
                    .1
                    .checked_add(leg.base_mantissa)
                    .ok_or_else(|| "realized FX base credit overflow".to_string())?;
            }
        }
    }

    for (u, (d, c)) in native_by_unit {
        if d != c {
            return Err(format!("native unit {u} unbalanced: {d} != {c}"));
        }
    }
    for (e, (d, c)) in base_by_entity {
        if d != c {
            return Err(format!("entity {e:?} base amounts unbalanced: {d} != {c}"));
        }
    }

    // The settled item and its conversion are the only two foreign legs.
    let foreign: Vec<_> = legs.iter().filter(|leg| leg.unit == quote_unit).collect();
    let functional: Vec<_> = legs.iter().filter(|leg| leg.unit == base_unit).collect();
    let [one, other] = foreign.as_slice() else {
        return Err("a settlement has one foreign item leg and one foreign conversion leg".into());
    };
    if foreign.len() + functional.len() != legs.len() {
        return Err("a settlement posts only in its foreign and its base unit".into());
    }
    if one.account == other.account
        || one.side == other.side
        || one.mantissa != other.mantissa
        || one.base_mantissa != other.base_mantissa
        || legs.iter().any(|leg| leg.entity != one.entity)
    {
        return Err(
            "the foreign item and its conversion differ in amount, basis or legal entity".into(),
        );
    }
    // Of the two accounts, the conversion account is the one that also takes
    // functional-currency legs.
    let takes_functional = |account: u128| functional.iter().any(|leg| leg.account == account);
    let (settled, conversion) = match (
        takes_functional(one.account),
        takes_functional(other.account),
    ) {
        (false, true) => (one, other),
        (true, false) => (other, one),
        _ => {
            return Err(
                "missing paired conversion account postings (FA-INV-01.realized-fx)".into(),
            );
        }
    };

    // What the settlement did in functional currency: the consideration at
    // the quote, and the gain or loss against the carried basis.
    let consideration = round_convert(
        settled.mantissa,
        quote_scale,
        base_scale,
        rate_num,
        rate_den,
        rounding_law,
    )?;
    let gain = consideration
        .checked_sub(settled.base_mantissa)
        .ok_or_else(|| "realized FX difference overflow".to_string())?;
    let is_debit = |side: Side| matches!(side, Side::Debit);
    let mut expected = vec![(is_debit(conversion.side), consideration)];
    if gain != 0 {
        let side = if gain > 0 {
            settled.side
        } else {
            conversion.side
        };
        let magnitude = gain
            .checked_abs()
            .ok_or_else(|| "realized FX magnitude overflow".to_string())?;
        expected.push((is_debit(side), magnitude));
    }
    expected.sort_unstable();

    // Those effects, and nothing else, stand outside the conversion account.
    let (on_conversion, effects): (Vec<_>, Vec<_>) = functional
        .into_iter()
        .partition(|leg| leg.account == conversion.account);
    let accounts: BTreeSet<_> = effects.iter().map(|leg| leg.account).collect();
    if accounts.len() != effects.len() {
        return Err("settlement consideration and realized FX share one account".into());
    }
    let mut posted: Vec<_> = effects
        .iter()
        .map(|leg| (is_debit(leg.side), leg.mantissa))
        .collect();
    posted.sort_unstable();
    if posted != expected {
        return Err(format!(
            "settlement consideration and realized FX do not follow from the rate document and the carried basis: expected (debit, amount) {expected:?}, posted {posted:?}"
        ));
    }
    // Each of them has its own opposite leg on the conversion account.
    let mut countered: Vec<_> = on_conversion
        .iter()
        .map(|leg| (is_debit(leg.side.flipped()), leg.mantissa))
        .collect();
    countered.sort_unstable();
    if countered != expected {
        return Err(format!(
            "the conversion account does not take an equal and opposite leg for every functional effect: expected (debit, amount) {expected:?}, countered {countered:?}"
        ));
    }

    Ok(())
}

/// Cell key in the reference functional-value register fold:
/// `(account, base_unit, period, entity)`.
pub type OracleFunctionalKey = (u128, u32, String, Option<String>);

/// Independently fold functional-value register cells `(debits, credits, entry_count)`
/// for `period` (`FA-INV-04.functional-fold`).
pub fn fold_functional_period(
    entries: &[OracleFunctionalEntry],
    base_unit: u32,
    period: &str,
) -> Result<BTreeMap<OracleFunctionalKey, (i128, i128, u64)>, String> {
    let mut cells: BTreeMap<OracleFunctionalKey, (i128, i128, u64)> = BTreeMap::new();
    for entry in entries {
        if entry.period != period || entry.legs.is_empty() || entry.is_pending {
            continue;
        }
        let mut touched = BTreeSet::new();
        let mut by_entity: BTreeMap<Option<String>, (i128, i128)> = BTreeMap::new();
        for leg in &entry.legs {
            if leg.base_unit != base_unit || leg.base_mantissa < 0 {
                return Err("leg missing nonnegative base_mantissa in base_unit".into());
            }
            if leg.unit == base_unit && leg.base_mantissa != leg.mantissa {
                return Err("base_unit leg base_mantissa != native mantissa".into());
            }
            let key = (
                leg.account,
                base_unit,
                period.to_string(),
                leg.entity.clone(),
            );
            let slot = cells.entry(key.clone()).or_insert((0, 0, 0));
            let e_slot = by_entity.entry(leg.entity.clone()).or_insert((0, 0));
            match leg.side {
                Side::Debit => {
                    slot.0 = slot
                        .0
                        .checked_add(leg.base_mantissa)
                        .ok_or_else(|| "functional debit overflow".to_string())?;
                    e_slot.0 = e_slot
                        .0
                        .checked_add(leg.base_mantissa)
                        .ok_or_else(|| "entity debit overflow".to_string())?;
                }
                Side::Credit => {
                    slot.1 = slot
                        .1
                        .checked_add(leg.base_mantissa)
                        .ok_or_else(|| "functional credit overflow".to_string())?;
                    e_slot.1 = e_slot
                        .1
                        .checked_add(leg.base_mantissa)
                        .ok_or_else(|| "entity credit overflow".to_string())?;
                }
            }
            touched.insert(key);
        }
        for (entity, (d, c)) in by_entity {
            if d != c {
                return Err(format!(
                    "entry functional base amounts unbalanced for entity {entity:?}: {d} != {c}"
                ));
            }
        }
        for key in touched {
            let slot = cells.get_mut(&key).unwrap();
            slot.2 += 1;
        }
    }
    Ok(cells)
}

/// Account item kind for the reference current-rate translation oracle (plan §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleTranslationKind {
    Asset,
    Liability,
    ContributedEquity { originating_date: i32 },
    Revenue,
    Expense,
    Dividend { declaration_date: i32 },
}

/// Input line for the reference current-rate translation oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleTranslationLine {
    pub account: u128,
    pub kind: OracleTranslationKind,
    pub side: Side,
    pub functional_mantissa: i128,
}

/// Output of the reference current-rate translation oracle (`ASC 830-30 / IAS 21.39`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleTranslationOutput {
    pub reporting_mantissas: Vec<i128>,
    pub total_assets_reporting: i128,
    pub total_liabilities_reporting: i128,
    pub total_contributed_equity_reporting: i128,
    pub total_revenue_reporting: i128,
    pub total_expense_reporting: i128,
    pub translated_net_income_reporting: i128,
    pub total_dividends_reporting: i128,
    pub ending_retained_earnings_reporting: i128,
    pub ending_cumulative_cta_credit: i128,
    pub delta_cta_credit: i128,
}

/// Independently compute current-rate translation (`ASC 830-30 / IAS 21.39`)
/// using [`Int`] limb arithmetic (`round_convert`).
#[allow(clippy::too_many_arguments)]
pub fn translate_current_rate_oracle(
    lines: &[OracleTranslationLine],
    functional_scale: u8,
    reporting_scale: u8,
    closing_quote: &OracleRateQuote,
    average_quote: &OracleRateQuote,
    historical_quotes: &BTreeMap<i32, OracleRateQuote>,
    prior_retained_earnings_functional: i128,
    prior_retained_earnings_reporting: i128,
    prior_cumulative_cta_credit: i128,
) -> Result<OracleTranslationOutput, String> {
    let mut func_dr = 0i128;
    let mut func_cr = prior_retained_earnings_functional;

    let mut reporting_mantissas = Vec::with_capacity(lines.len());
    let mut total_assets = 0i128;
    let mut total_liabilities = 0i128;
    let mut total_equity = 0i128;
    let mut total_revenue = 0i128;
    let mut total_expense = 0i128;
    let mut total_dividends = 0i128;

    for (idx, line) in lines.iter().enumerate() {
        if line.functional_mantissa <= 0 {
            return Err(format!("line {idx} has non-positive functional_mantissa"));
        }
        match line.side {
            Side::Debit => {
                func_dr = func_dr
                    .checked_add(line.functional_mantissa)
                    .ok_or_else(|| "functional debit overflow".to_string())?;
            }
            Side::Credit => {
                func_cr = func_cr
                    .checked_add(line.functional_mantissa)
                    .ok_or_else(|| "functional credit overflow".to_string())?;
            }
        }
        let quote = match line.kind {
            OracleTranslationKind::Asset | OracleTranslationKind::Liability => closing_quote,
            OracleTranslationKind::Revenue | OracleTranslationKind::Expense => average_quote,
            OracleTranslationKind::ContributedEquity { originating_date } => {
                historical_quotes.get(&originating_date).ok_or_else(|| {
                    format!("missing historical SpotClose rate for date {originating_date}")
                })?
            }
            OracleTranslationKind::Dividend { declaration_date } => {
                historical_quotes.get(&declaration_date).ok_or_else(|| {
                    format!("missing historical SpotClose rate for date {declaration_date}")
                })?
            }
        };
        let rep = round_convert(
            line.functional_mantissa,
            functional_scale,
            reporting_scale,
            quote.rate_num,
            quote.rate_den,
            &quote.rounding_law,
        )?;
        reporting_mantissas.push(rep);

        let accum = |slot: &mut i128, add: bool, label: &str| -> Result<(), String> {
            *slot = if add {
                slot.checked_add(rep)
            } else {
                slot.checked_sub(rep)
            }
            .ok_or_else(|| format!("reporting {label} overflow"))?;
            Ok(())
        };
        match (line.kind, line.side) {
            (OracleTranslationKind::Asset, Side::Debit) => {
                accum(&mut total_assets, true, "assets")?
            }
            (OracleTranslationKind::Asset, Side::Credit) => {
                accum(&mut total_assets, false, "assets")?
            }
            (OracleTranslationKind::Liability, Side::Credit) => {
                accum(&mut total_liabilities, true, "liabilities")?
            }
            (OracleTranslationKind::Liability, Side::Debit) => {
                accum(&mut total_liabilities, false, "liabilities")?
            }
            (OracleTranslationKind::ContributedEquity { .. }, Side::Credit) => {
                accum(&mut total_equity, true, "equity")?
            }
            (OracleTranslationKind::ContributedEquity { .. }, Side::Debit) => {
                accum(&mut total_equity, false, "equity")?
            }
            (OracleTranslationKind::Revenue, Side::Credit) => {
                accum(&mut total_revenue, true, "revenue")?
            }
            (OracleTranslationKind::Revenue, Side::Debit) => {
                accum(&mut total_revenue, false, "revenue")?
            }
            (OracleTranslationKind::Expense, Side::Debit) => {
                accum(&mut total_expense, true, "expense")?
            }
            (OracleTranslationKind::Expense, Side::Credit) => {
                accum(&mut total_expense, false, "expense")?
            }
            (OracleTranslationKind::Dividend { .. }, Side::Debit) => {
                accum(&mut total_dividends, true, "dividends")?
            }
            (OracleTranslationKind::Dividend { .. }, Side::Credit) => {
                accum(&mut total_dividends, false, "dividends")?
            }
        }
    }

    if func_dr != func_cr {
        return Err(format!(
            "functional trial balance unbalanced: debits {func_dr} != credits {func_cr}"
        ));
    }

    let translated_net_income = total_revenue
        .checked_sub(total_expense)
        .ok_or_else(|| "translated net income overflow".to_string())?;
    let ending_re = prior_retained_earnings_reporting
        .checked_add(translated_net_income)
        .and_then(|v| v.checked_sub(total_dividends))
        .ok_or_else(|| "ending retained earnings overflow".to_string())?;
    let net_assets = total_assets
        .checked_sub(total_liabilities)
        .ok_or_else(|| "net assets overflow".to_string())?;
    let non_cta_equity = total_equity
        .checked_add(ending_re)
        .ok_or_else(|| "non-cta equity overflow".to_string())?;
    let ending_cta = net_assets
        .checked_sub(non_cta_equity)
        .ok_or_else(|| "ending CTA overflow".to_string())?;
    let delta_cta = ending_cta
        .checked_sub(prior_cumulative_cta_credit)
        .ok_or_else(|| "delta CTA overflow".to_string())?;

    Ok(OracleTranslationOutput {
        reporting_mantissas,
        total_assets_reporting: total_assets,
        total_liabilities_reporting: total_liabilities,
        total_contributed_equity_reporting: total_equity,
        total_revenue_reporting: total_revenue,
        total_expense_reporting: total_expense,
        translated_net_income_reporting: translated_net_income,
        total_dividends_reporting: total_dividends,
        ending_retained_earnings_reporting: ending_re,
        ending_cumulative_cta_credit: ending_cta,
        delta_cta_credit: delta_cta,
    })
}

/// Remeasurement basis for the reference temporal-method oracle (plan §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleRemeasurementBasis {
    MonetaryClosing,
    NonMonetaryHistorical { acquisition_date: i32 },
    HistoricalCostAllocation { acquisition_date: i32 },
    FlowAverage,
}

/// Input line for the reference temporal-method remeasurement oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleRemeasurementLine {
    pub account: u128,
    pub is_income_statement: bool,
    pub basis: OracleRemeasurementBasis,
    pub side: Side,
    pub record_mantissa: i128,
}

/// Output of the reference temporal-method remeasurement oracle (`ASC 830-10-45-17 / IAS 21.23`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleRemeasurementOutput {
    pub functional_mantissas: Vec<i128>,
    pub pre_fx_net_income_functional: i128,
    pub cumulative_remeasurement_gain_credit: i128,
    pub delta_remeasurement_gain_credit: i128,
    pub remeasured_net_income_functional: i128,
    pub ending_retained_earnings_functional: i128,
}

/// Independently compute temporal-method remeasurement (`ASC 830-10-45-17 / IAS 21.23`)
/// using [`Int`] limb arithmetic (`round_convert`).
#[allow(clippy::too_many_arguments)]
pub fn remeasure_temporal_oracle(
    lines: &[OracleRemeasurementLine],
    record_scale: u8,
    functional_scale: u8,
    closing_quote: &OracleRateQuote,
    average_quote: &OracleRateQuote,
    historical_quotes: &BTreeMap<i32, OracleRateQuote>,
    prior_retained_earnings_record: i128,
    prior_retained_earnings_functional: i128,
    prior_cumulative_remeasurement_gain_credit: i128,
) -> Result<OracleRemeasurementOutput, String> {
    let mut rec_dr = 0i128;
    let mut rec_cr = prior_retained_earnings_record;

    let mut functional_mantissas = Vec::with_capacity(lines.len());
    let mut bs_dr_minus_cr = 0i128;
    let mut pre_fx_pnl_cr_minus_dr = 0i128;

    for (idx, line) in lines.iter().enumerate() {
        if line.record_mantissa <= 0 {
            return Err(format!("line {idx} has non-positive record_mantissa"));
        }
        match line.side {
            Side::Debit => {
                rec_dr = rec_dr
                    .checked_add(line.record_mantissa)
                    .ok_or_else(|| "record debit overflow".to_string())?;
            }
            Side::Credit => {
                rec_cr = rec_cr
                    .checked_add(line.record_mantissa)
                    .ok_or_else(|| "record credit overflow".to_string())?;
            }
        }
        let quote = match line.basis {
            OracleRemeasurementBasis::MonetaryClosing => closing_quote,
            OracleRemeasurementBasis::FlowAverage => average_quote,
            OracleRemeasurementBasis::NonMonetaryHistorical { acquisition_date }
            | OracleRemeasurementBasis::HistoricalCostAllocation { acquisition_date } => {
                historical_quotes.get(&acquisition_date).ok_or_else(|| {
                    format!("missing historical SpotClose rate for date {acquisition_date}")
                })?
            }
        };
        let func = round_convert(
            line.record_mantissa,
            record_scale,
            functional_scale,
            quote.rate_num,
            quote.rate_den,
            &quote.rounding_law,
        )?;
        functional_mantissas.push(func);

        if line.is_income_statement {
            match line.side {
                Side::Credit => {
                    pre_fx_pnl_cr_minus_dr = pre_fx_pnl_cr_minus_dr
                        .checked_add(func)
                        .ok_or_else(|| "pre-fx income overflow".to_string())?;
                }
                Side::Debit => {
                    pre_fx_pnl_cr_minus_dr = pre_fx_pnl_cr_minus_dr
                        .checked_sub(func)
                        .ok_or_else(|| "pre-fx income overflow".to_string())?;
                }
            }
        } else {
            match line.side {
                Side::Debit => {
                    bs_dr_minus_cr = bs_dr_minus_cr
                        .checked_add(func)
                        .ok_or_else(|| "remeasured balance sheet overflow".to_string())?;
                }
                Side::Credit => {
                    bs_dr_minus_cr = bs_dr_minus_cr
                        .checked_sub(func)
                        .ok_or_else(|| "remeasured balance sheet overflow".to_string())?;
                }
            }
        }
    }

    if rec_dr != rec_cr {
        return Err(format!(
            "record-currency trial balance unbalanced: debits {rec_dr} != credits {rec_cr}"
        ));
    }

    // Since prior_retained_earnings_functional = prior_pre_fx_re + prior_cumulative_remeasurement_gain_credit,
    // the delta-cumulative remeasurement gain/loss for this period is:
    //   delta_gain = bs_dr_minus_cr - (prior_retained_earnings_functional + pre_fx_pnl_cr_minus_dr)
    // and cumulative_gain = prior_cumulative_remeasurement_gain_credit + delta_gain.
    let prior_plus_pnl = prior_retained_earnings_functional
        .checked_add(pre_fx_pnl_cr_minus_dr)
        .ok_or_else(|| "delta remeasurement gain overflow".to_string())?;
    let delta_gain = bs_dr_minus_cr
        .checked_sub(prior_plus_pnl)
        .ok_or_else(|| "delta remeasurement gain overflow".to_string())?;
    let cumulative_gain = prior_cumulative_remeasurement_gain_credit
        .checked_add(delta_gain)
        .ok_or_else(|| "cumulative remeasurement gain overflow".to_string())?;
    let remeasured_ni = pre_fx_pnl_cr_minus_dr
        .checked_add(delta_gain)
        .ok_or_else(|| "remeasured net income overflow".to_string())?;
    let ending_re = prior_retained_earnings_functional
        .checked_add(remeasured_ni)
        .ok_or_else(|| "ending retained earnings overflow".to_string())?;

    Ok(OracleRemeasurementOutput {
        functional_mantissas,
        pre_fx_net_income_functional: pre_fx_pnl_cr_minus_dr,
        cumulative_remeasurement_gain_credit: cumulative_gain,
        delta_remeasurement_gain_credit: delta_gain,
        remeasured_net_income_functional: remeasured_ni,
        ending_retained_earnings_functional: ending_re,
    })
}

#[cfg(test)]
mod carrying_tests {
    use super::*;

    #[test]
    fn revalued_allocation_conserves_aggregate_and_breaks_ties_by_item_order() {
        for (target, inputs, expected) in [
            (2, vec![(1, 1), (1, 1), (1, 1)], vec![1, 1, 0]),
            (4, vec![(1, 7), (1, 1), (1, 0)], vec![2, 1, 1]),
            (5, vec![(1, 4), (2, 1)], vec![2, 3]),
            (0, vec![(1, 2), (2, 5)], vec![0, 0]),
            (
                i128::MAX,
                vec![(i128::MAX - 1, i128::MAX - 1), (1, 1)],
                vec![i128::MAX - 1, 1],
            ),
        ] {
            let items = allocate_revalued_carrying(target, &inputs).unwrap();
            assert_eq!(
                items
                    .iter()
                    .map(|item| item.carrying_base)
                    .collect::<Vec<_>>(),
                expected,
            );
            assert_eq!(
                items.iter().fold(Int::zero(), |sum, item| {
                    sum.add(&Int::from_i128(item.carrying_base))
                }),
                Int::from_i128(target),
            );
            for (item, (native, historical)) in items.iter().zip(inputs) {
                assert_eq!(item.native, native);
                assert_eq!(item.historical_base, historical);
            }
        }
        // A zero net revaluation still needs two recorded item adjustments:
        // the item carrying two units loses one and the other gains one.
        let allocated = allocate_revalued_carrying(2, &[(1, 2), (1, 0)]).unwrap();
        assert_eq!(
            allocated[0].carrying_base - allocated[0].historical_base,
            -1
        );
        assert_eq!(allocated[1].carrying_base - allocated[1].historical_base, 1);

        for (target, items) in [
            (-1, vec![(1, 1)]),
            (1, vec![]),
            (1, vec![(0, 1)]),
            (1, vec![(-1, 1)]),
            (1, vec![(1, -1)]),
            (1, vec![(i128::MAX, 0), (1, 0)]),
            (1, vec![(1, i128::MAX), (1, 1)]),
            (1, vec![(1, 0); 4097]),
        ] {
            assert!(allocate_revalued_carrying(target, &items).is_err());
        }
    }

    #[test]
    fn revalued_relief_keeps_historical_and_total_rounding_and_final_remainders() {
        for (initial, expected) in [
            (
                OracleRevaluedCarrying {
                    native: 3,
                    historical_base: 10,
                    carrying_base: 13,
                },
                vec![(3, 4, 1), (4, 4, 0), (3, 5, 2)],
            ),
            (
                OracleRevaluedCarrying {
                    native: 3,
                    historical_base: 10,
                    carrying_base: 1,
                },
                vec![(3, 0, -3), (4, 0, -4), (3, 1, -2)],
            ),
            (
                OracleRevaluedCarrying {
                    native: 2,
                    historical_base: 1,
                    carrying_base: 3,
                },
                vec![(0, 2, 2), (1, 1, 0)],
            ),
            (
                OracleRevaluedCarrying {
                    native: 2,
                    historical_base: 3,
                    carrying_base: 1,
                },
                vec![(2, 0, -2), (1, 1, 0)],
            ),
        ] {
            let mut open = initial;
            let mut released_historical = Int::zero();
            let mut released_total = Int::zero();
            let mut released_valuation = Int::zero();
            for (historical, total, valuation) in expected {
                let relief = remaining_revalued_carrying_relief(open, 1).unwrap();
                assert_eq!(
                    relief,
                    OracleRevaluedRelief {
                        native: 1,
                        historical_base: historical,
                        carrying_base: total,
                        valuation,
                    }
                );
                open.native = Int::from_i128(open.native)
                    .sub(&Int::from_i128(relief.native))
                    .to_i128()
                    .unwrap();
                open.historical_base = Int::from_i128(open.historical_base)
                    .sub(&Int::from_i128(relief.historical_base))
                    .to_i128()
                    .unwrap();
                open.carrying_base = Int::from_i128(open.carrying_base)
                    .sub(&Int::from_i128(relief.carrying_base))
                    .to_i128()
                    .unwrap();
                released_historical =
                    released_historical.add(&Int::from_i128(relief.historical_base));
                released_total = released_total.add(&Int::from_i128(relief.carrying_base));
                released_valuation = released_valuation.add(&Int::from_i128(relief.valuation));
            }
            assert_eq!(
                open,
                OracleRevaluedCarrying {
                    native: 0,
                    historical_base: 0,
                    carrying_base: 0
                }
            );
            assert_eq!(released_historical, Int::from_i128(initial.historical_base));
            assert_eq!(released_total, Int::from_i128(initial.carrying_base));
            assert_eq!(
                released_valuation,
                Int::from_i128(initial.carrying_base).sub(&Int::from_i128(initial.historical_base))
            );
        }
        let maximum = OracleRevaluedCarrying {
            native: i128::MAX,
            historical_base: i128::MAX,
            carrying_base: i128::MAX - 1,
        };
        assert_eq!(
            remaining_revalued_carrying_relief(maximum, i128::MAX).unwrap(),
            OracleRevaluedRelief {
                native: i128::MAX,
                historical_base: i128::MAX,
                carrying_base: i128::MAX - 1,
                valuation: -1,
            }
        );
        for application in [0, -1, 4] {
            assert!(
                remaining_revalued_carrying_relief(
                    OracleRevaluedCarrying {
                        native: 3,
                        historical_base: 10,
                        carrying_base: 13,
                    },
                    application
                )
                .is_err()
            );
        }
    }

    #[test]
    fn an_item_revaluation_is_undone_newest_first_and_only_while_it_is_the_latest_effect() {
        use OracleItemEffectKind::{Other, Revaluation, RevaluationUndo};
        use OracleItemUndoRefusal::{AlreadyUndone, LaterEffect, NotAnItemRevaluation, UndoOfUndo};
        let state = |native, historical_base, carrying_base| OracleRevaluedCarrying {
            native,
            historical_base,
            carrying_base,
        };
        let effect = |entry, kind, after| OracleItemEffect { entry, kind, after };
        let (booked, march, april) = (state(3, 10, 10), state(3, 10, 13), state(3, 10, 9));
        let untouched = (state(5, 17, 17), vec![]);
        let both = vec![effect(1, Revaluation, march), effect(2, Revaluation, april)];
        let items = [(booked, both.clone()), untouched.clone()];

        // March is no longer the latest effect: April is named.
        assert_eq!(undo_item_revaluation(&items, 1), Err(LaterEffect(2)));
        // April's undo restores March's state; the other item keeps its own.
        assert_eq!(
            undo_item_revaluation(&items, 2),
            Ok(vec![march, untouched.0])
        );

        // Once April is undone (entry 3), March is the latest effect again and
        // its undo restores the booked state. The undo itself is final, and
        // April cannot be undone twice.
        let mut undone = both;
        undone.push(effect(3, RevaluationUndo { undoes: 2 }, march));
        let items = [(booked, undone), untouched.clone()];
        assert_eq!(
            undo_item_revaluation(&items, 1),
            Ok(vec![booked, untouched.0])
        );
        assert_eq!(undo_item_revaluation(&items, 3), Err(UndoOfUndo));
        assert_eq!(undo_item_revaluation(&items, 2), Err(AlreadyUndone));

        // A receipt and the receipt's own undo both stay effects on the item:
        // the latest one is named.
        let paid = vec![
            effect(1, Revaluation, march),
            effect(4, Other, state(2, 7, 9)),
            effect(5, Other, march),
        ];
        assert_eq!(
            undo_item_revaluation(&[(booked, paid)], 1),
            Err(LaterEffect(5))
        );

        // Only an item revaluation is undone by this law.
        let receipt = [(booked, vec![effect(4, Other, state(2, 7, 7))])];
        assert_eq!(
            undo_item_revaluation(&receipt, 4),
            Err(NotAnItemRevaluation)
        );
        assert_eq!(
            undo_item_revaluation(&[untouched], 1),
            Err(NotAnItemRevaluation)
        );
    }

    #[test]
    fn revalued_undo_restores_recorded_relief_after_a_later_reallocation() {
        let initial = OracleRevaluedCarrying {
            native: 3,
            historical_base: 10,
            carrying_base: 13,
        };
        let recorded = remaining_revalued_carrying_relief(initial, 1).unwrap();
        assert_eq!(
            (
                recorded.historical_base,
                recorded.carrying_base,
                recorded.valuation
            ),
            (3, 4, 1)
        );
        // The two remaining native units are subsequently revalued to six.
        let revalued = allocate_revalued_carrying(6, &[(2, 7)]).unwrap()[0];
        let recomputed = remaining_revalued_carrying_relief(revalued, 1).unwrap();
        assert_ne!(recomputed, recorded);
        let restored = OracleRevaluedCarrying {
            native: Int::from_i128(revalued.native)
                .add(&Int::from_i128(recorded.native))
                .to_i128()
                .unwrap(),
            historical_base: Int::from_i128(revalued.historical_base)
                .add(&Int::from_i128(recorded.historical_base))
                .to_i128()
                .unwrap(),
            carrying_base: Int::from_i128(revalued.carrying_base)
                .add(&Int::from_i128(recorded.carrying_base))
                .to_i128()
                .unwrap(),
        };
        assert_eq!(
            restored,
            OracleRevaluedCarrying {
                native: 3,
                historical_base: 10,
                carrying_base: 10,
            }
        );
        assert_eq!(
            remaining_revalued_carrying_relief(restored, 3).unwrap(),
            OracleRevaluedRelief {
                native: 3,
                historical_base: 10,
                carrying_base: 10,
                valuation: 0,
            }
        );
    }

    #[test]
    fn relief_has_literal_half_even_final_zero_and_wide_boundaries() {
        for (native, base, application, expected) in [
            (2, 1, 1, 0),
            (2, 3, 1, 2),
            (3, 10, 1, 3),
            (2, 7, 1, 4),
            (1, 3, 1, 3),
            (3, 1, 2, 1),
            (3, 0, 1, 0),
            (3, 0, 3, 0),
            (i128::MAX, i128::MAX, i128::MAX - 1, i128::MAX - 1),
            (i128::MAX, i128::MAX - 1, i128::MAX - 2, i128::MAX - 3),
            (2, i128::MAX, 1, i128::MAX / 2 + 1),
            (1, i128::MAX, 1, i128::MAX),
        ] {
            assert_eq!(
                remaining_carrying_relief(native, base, application),
                Ok(expected),
                "native={native}, base={base}, application={application}",
            );
        }
        for (native, base, application) in [
            (0, 1, 1),
            (-1, 1, 1),
            (1, -1, 1),
            (3, 1, 0),
            (3, 1, -1),
            (3, 1, 4),
        ] {
            assert!(remaining_carrying_relief(native, base, application).is_err());
        }
    }

    #[test]
    fn capacity_checks_stock_gross_columns_and_final_pending_state_with_limbs() {
        let entry = |amount, base_amount| OracleFunctionalEntry {
            period: "P1".into(),
            is_pending: false,
            is_resolved: false,
            legs: [Side::Debit, Side::Credit]
                .into_iter()
                .enumerate()
                .map(|(index, side)| OracleRealizedLeg {
                    side,
                    account: 10 + index as u128,
                    unit: 2,
                    mantissa: amount,
                    base_unit: 1,
                    base_mantissa: base_amount,
                    entity: Some("A".into()),
                })
                .collect(),
        };
        let maximum = entry(1, i128::MAX);
        assert_eq!(
            admit_register_capacity(std::slice::from_ref(&maximum), 1),
            Ok(())
        );
        let mut other_subset = entry(1, 1);
        other_subset.period = "P2".into();
        for leg in &mut other_subset.legs {
            leg.entity = Some("B".into());
        }
        assert!(matches!(
            admit_register_capacity(&[maximum.clone(), other_subset.clone()], 1),
            Err(OracleCapacityError::Exceeded {
                entry: 1,
                account: 10,
                functional: true,
                pending: false,
                side: Side::Debit,
                ..
            })
        ));
        // Independent accounts do not share a report-total capacity column.
        let mut other_accounts = maximum.clone();
        for leg in &mut other_accounts.legs {
            leg.account += 2;
        }
        assert_eq!(
            admit_register_capacity(&[maximum.clone(), other_accounts], 1),
            Ok(())
        );
        let mut opposite = maximum.clone();
        for leg in &mut opposite.legs {
            leg.side = leg.side.flipped();
        }
        let mut net_zero = vec![maximum.clone(), opposite];
        assert_eq!(admit_register_capacity(&net_zero, 1), Ok(()));
        net_zero.push(entry(1, 1));
        assert!(matches!(
            admit_register_capacity(&net_zero, 1),
            Err(OracleCapacityError::Exceeded {
                functional: true,
                ..
            })
        ));
        // Zero functional carrying value never waives native capacity.
        assert!(matches!(
            admit_register_capacity(&[entry(i128::MAX, 0), entry(1, 0)], 1),
            Err(OracleCapacityError::Exceeded {
                functional: false,
                ..
            })
        ));
        let mut hold = maximum;
        hold.is_pending = true;
        let mut next = other_subset;
        next.is_pending = true;
        assert!(matches!(
            admit_register_capacity(&[hold.clone(), next.clone()], 1),
            Err(OracleCapacityError::Exceeded { pending: true, .. })
        ));
        hold.is_resolved = true;
        assert_eq!(admit_register_capacity(&[next, hold], 1), Ok(()));
        for (native, functional, unit, base_unit) in
            [(-1, 1, 2, 1), (1, -1, 2, 1), (1, 1, 2, 3), (1, 2, 1, 1)]
        {
            let mut malformed = entry(native, functional);
            malformed.legs[0].unit = unit;
            malformed.legs[0].base_unit = base_unit;
            assert_eq!(
                admit_register_capacity(&[malformed], 1),
                Err(OracleCapacityError::InvalidLeg { entry: 0, leg: 0 })
            );
        }
    }

    #[test]
    fn zero_relief_and_exact_undo_preserve_native_effects_and_functional_folds() {
        let leg = |side, account, unit, mantissa, base_mantissa| OracleRealizedLeg {
            side,
            account,
            unit,
            mantissa,
            base_unit: 1,
            base_mantissa,
            entity: None,
        };
        let legs = vec![
            leg(Side::Credit, 10, 2, 1, 0),
            leg(Side::Debit, 20, 2, 1, 0),
            leg(Side::Debit, 30, 1, 2, 2),
            leg(Side::Credit, 20, 1, 2, 2),
            leg(Side::Credit, 40, 1, 2, 2),
            leg(Side::Debit, 20, 1, 2, 2),
        ];
        verify_realized_fx(&legs, 1, 2, 2, 2, 2, 1, "HalfEven").unwrap();
        let mut reversed = legs.clone();
        for leg in &mut reversed {
            leg.side = leg.side.flipped();
        }
        verify_realized_fx(&reversed, 1, 2, 2, 2, 2, 1, "HalfEven").unwrap();
        // Without its conversion legs the entry still balances per unit and
        // in functional currency, but nothing pairs the cash or the gain.
        let unpaired: Vec<_> = legs
            .iter()
            .filter(|leg| leg.account != 20 || leg.unit != 1)
            .cloned()
            .collect();
        verify_realized_fx(&unpaired, 1, 2, 2, 2, 2, 1, "HalfEven").unwrap_err();
        let entries = [legs, reversed].map(|legs| OracleFunctionalEntry {
            period: "P1".into(),
            is_pending: false,
            is_resolved: false,
            legs,
        });
        let cells = fold_functional_period(&entries, 1, "P1").unwrap();
        assert_eq!(cells[&(20, 1, "P1".into(), None)], (4, 4, 2));
        assert_eq!(cells[&(30, 1, "P1".into(), None)], (2, 2, 2));
    }

    #[test]
    fn a_settlement_pairs_every_functional_effect_on_the_conversion_account() {
        let leg = |side, account, unit, mantissa, base_mantissa| OracleRealizedLeg {
            side,
            account,
            unit,
            mantissa,
            base_unit: 1,
            base_mantissa,
            entity: None,
        };
        let check = |legs: &[OracleRealizedLeg], rate_num| {
            verify_realized_fx(legs, 1, 2, 2, 2, rate_num, 100, "HalfEven")
        };
        // Plan §5.2: EUR 1,000 carried at USD 1,050 and settled at 1.10.
        // Accounts: 10 receivable, 20 conversion, 30 cash, 40 realized FX.
        let gain = vec![
            leg(Side::Credit, 10, 2, 100_000, 105_000),
            leg(Side::Debit, 20, 2, 100_000, 105_000),
            leg(Side::Debit, 30, 1, 110_000, 110_000),
            leg(Side::Credit, 20, 1, 110_000, 110_000),
            leg(Side::Credit, 40, 1, 5_000, 5_000),
            leg(Side::Debit, 20, 1, 5_000, 5_000),
        ];
        check(&gain, 110).unwrap();
        // The same item settled at 1.00 loses USD 50.
        let loss = vec![
            leg(Side::Credit, 10, 2, 100_000, 105_000),
            leg(Side::Debit, 20, 2, 100_000, 105_000),
            leg(Side::Debit, 30, 1, 100_000, 100_000),
            leg(Side::Credit, 20, 1, 100_000, 100_000),
            leg(Side::Debit, 40, 1, 5_000, 5_000),
            leg(Side::Credit, 20, 1, 5_000, 5_000),
        ];
        check(&loss, 100).unwrap();
        // At the carried rate there is nothing to realize.
        let level = vec![
            leg(Side::Credit, 10, 2, 100_000, 105_000),
            leg(Side::Debit, 20, 2, 100_000, 105_000),
            leg(Side::Debit, 30, 1, 105_000, 105_000),
            leg(Side::Credit, 20, 1, 105_000, 105_000),
        ];
        check(&level, 105).unwrap();

        // The old five-leg entry nets the cash against the relief on the
        // conversion account and leaves the gain without its own leg there.
        let netted = [
            gain[0].clone(),
            gain[1].clone(),
            leg(Side::Credit, 20, 1, 105_000, 105_000),
            gain[2].clone(),
            gain[4].clone(),
        ];
        // The gain on the wrong side, balanced by a wrong amount of cash.
        let turned = [
            gain[0].clone(),
            gain[1].clone(),
            leg(Side::Debit, 30, 1, 100_000, 100_000),
            leg(Side::Credit, 20, 1, 100_000, 100_000),
            loss[4].clone(),
            loss[5].clone(),
        ];
        // A balanced extra pair that no part of the settlement explains.
        let mut extra = gain.clone();
        extra.push(leg(Side::Debit, 50, 1, 700, 700));
        extra.push(leg(Side::Credit, 20, 1, 700, 700));
        for (what, legs) in [
            ("netted conversion", &netted[..]),
            ("cash off the quote", &turned[..]),
            ("unexplained pair", &extra[..]),
            ("gain that is not there", &gain[..4]),
        ] {
            check(legs, 110).expect_err(what);
        }
    }

    /// fa-grdf: shares bought in euros are one entry. Its money is valued and
    /// balances in the book's currency; the shares balance in shares alone.
    #[test]
    fn base_totals_cover_money_legs_only() {
        const USD: u32 = 1;
        const EUR: u32 = 2;
        const SHARE: u32 = 3;
        let leg = |side, account, unit, mantissa| OracleFxLeg {
            side,
            account,
            unit,
            mantissa,
            entity: None,
        };
        let quote = |rate_num, rate_den| {
            BTreeMap::from([(
                EUR,
                OracleRateQuote {
                    quote_unit: EUR,
                    quote_scale: 2,
                    rate_num,
                    rate_den,
                    rounding_law: "HalfEven".into(),
                },
            )])
        };
        let shares = BTreeSet::from([SHARE]);

        // 10 shares at a cost of $11.00, paid with €10.00 at 1.10.
        let purchase = [
            leg(Side::Debit, 1300, SHARE, 10),
            leg(Side::Credit, 1310, SHARE, 10),
            leg(Side::Debit, 1300, USD, 1100),
            leg(Side::Credit, 1590, USD, 1100),
            leg(Side::Debit, 1590, EUR, 1000),
            leg(Side::Credit, 1288, EUR, 1000),
        ];
        let valued = value_entry_legs(&purchase, &shares, USD, 2, &quote(11, 10)).unwrap();
        assert_eq!(
            valued,
            OracleEntryValuation {
                base_mantissas: vec![None, None, Some(1100), Some(1100), Some(1100), Some(1100)],
                base_debits: 2200,
                base_credits: 2200,
                residual: None,
            }
        );

        // A residual lands on a money leg, named by its place in the entry.
        let rounded = [
            leg(Side::Debit, 1300, SHARE, 5),
            leg(Side::Credit, 1310, SHARE, 5),
            leg(Side::Debit, 1200, EUR, 3),
            leg(Side::Debit, 1200, EUR, 3),
            leg(Side::Credit, 4000, EUR, 6),
        ];
        let valued = value_entry_legs(&rounded, &shares, USD, 2, &quote(1, 2)).unwrap();
        assert_eq!(
            valued.base_mantissas,
            [None, None, Some(2), Some(2), Some(4)]
        );
        assert_eq!((valued.base_debits, valued.base_credits), (4, 4));
        assert_eq!(valued.residual, Some((4, 1)));
        // Without the shares, the same money is valued the same way.
        let money = value_entity_legs(&rounded[2..], USD, 2, &quote(1, 2)).unwrap();
        assert_eq!(money.base_mantissas, [2, 2, 4]);
        assert_eq!(money.residual, Some((2, 1)));

        // No rate values a quantity, and shares balance in shares.
        let mut priced = quote(11, 10);
        priced.insert(
            SHARE,
            OracleRateQuote {
                quote_unit: SHARE,
                quote_scale: 0,
                rate_num: 110,
                rate_den: 1,
                rounding_law: "HalfEven".into(),
            },
        );
        let err = value_entry_legs(&purchase, &shares, USD, 2, &priced).unwrap_err();
        assert!(err.contains("a quantity"), "{err}");
        let mut short = purchase.clone();
        short[1].mantissa = 9;
        let err = value_entry_legs(&short, &shares, USD, 2, &quote(11, 10)).unwrap_err();
        assert!(err.contains("do not balance"), "{err}");
        // Read as money, the shares find no rate: the oracle never values them.
        let err =
            value_entry_legs(&purchase, &BTreeSet::new(), USD, 2, &quote(11, 10)).unwrap_err();
        assert!(
            err.contains("missing rate quote for foreign unit 3"),
            "{err}"
        );
    }

    #[test]
    fn remeasure_temporal_oracle_returns_err_instead_of_panicking_on_overflow() {
        let par = OracleRateQuote {
            quote_unit: 1,
            quote_scale: 2,
            rate_num: 1,
            rate_den: 1,
            rounding_law: "HalfEven".into(),
        };
        let lines = vec![
            OracleRemeasurementLine {
                account: 1000,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::MonetaryClosing,
                side: Side::Debit,
                record_mantissa: i128::MAX,
            },
            OracleRemeasurementLine {
                account: 1010,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::MonetaryClosing,
                side: Side::Debit,
                record_mantissa: 1,
            },
        ];
        let err = remeasure_temporal_oracle(&lines, 2, 2, &par, &par, &BTreeMap::new(), 0, 0, 0)
            .unwrap_err();
        assert!(err.contains("overflow"), "{err}");

        let pnl_lines = vec![
            OracleRemeasurementLine {
                account: 1000,
                is_income_statement: false,
                basis: OracleRemeasurementBasis::MonetaryClosing,
                side: Side::Debit,
                record_mantissa: 100,
            },
            OracleRemeasurementLine {
                account: 4000,
                is_income_statement: true,
                basis: OracleRemeasurementBasis::FlowAverage,
                side: Side::Credit,
                record_mantissa: 100,
            },
        ];
        let err = remeasure_temporal_oracle(
            &pnl_lines,
            2,
            2,
            &par,
            &par,
            &BTreeMap::new(),
            0,
            i128::MAX,
            0,
        )
        .unwrap_err();
        assert!(err.contains("overflow"), "{err}");
    }
}
