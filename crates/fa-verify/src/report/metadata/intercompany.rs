//! Independent interpretation of native atomic intercompany declarations.
//!
//! These checks validate the authenticated literal monetary profile. They do
//! not assert posting authority, account policy or transactional key admission.

use std::collections::{BTreeMap, BTreeSet};

use crate::codec::Reader;
use crate::envelope::{Leg, LegDetails, proposal_legs_and_details};

use super::{ReportError, failed, text};

fn invalid(message: &'static str) -> ReportError {
    failed("intercompany_pairs", message)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::report) struct Pair {
    pub key: String,
    pub left: usize,
    pub right: usize,
    pub difference: Option<usize>,
}

pub(super) fn validate(proposal: &[u8], bytes: &[u8]) -> Result<(), ReportError> {
    let (legs, details) = proposal_legs_and_details(proposal)?;
    validate_pairs(bytes, &legs, &details).map(|_| ())
}

fn signed(debit: bool, mantissa: i128) -> Option<i128> {
    if debit {
        Some(mantissa)
    } else {
        mantissa.checked_neg()
    }
}

pub(in crate::report) fn validate_pairs(
    bytes: &[u8],
    legs: &[Leg],
    details: &[LegDetails],
) -> Result<Vec<Pair>, ReportError> {
    if bytes.len() > 65_536 || legs.len() != details.len() {
        return Err(invalid(
            "intercompany declaration exceeds its bound or has incomplete legs",
        ));
    }
    let mut r = Reader::new(bytes);
    let version = r.u16("intercompany.version")?;
    if version != 1 && version != 2 {
        return Err(invalid("unsupported intercompany declaration version"));
    }
    let min_item = if version == 2 { 10 } else { 9 };
    let count = r.count(2_048, min_item, "intercompany.pairs")?;
    if count == 0 {
        return Err(invalid(
            "intercompany declarations must contain a complete pair",
        ));
    }
    let fx_valued = details.iter().any(|d| d.base_amount.is_some());
    let base_unit = if fx_valued {
        details.first().and_then(|d| d.base_amount.map(|(u, _)| u))
    } else {
        None
    };
    let unit = legs.first().map(|leg| leg.unit);
    let mut entities = Vec::with_capacity(details.len());
    let mut unit_totals = BTreeMap::<(u128, u32), (i128, i128)>::new();
    let mut base_totals = BTreeMap::<u128, (i128, i128)>::new();
    for (leg, detail) in legs.iter().zip(details) {
        if leg.mantissa < 0 {
            return Err(invalid(
                "native intercompany entries require nonnegative amounts",
            ));
        }
        let mut dimensions = detail
            .dimensions
            .iter()
            .filter(|(kind, _)| *kind == 1)
            .map(|(_, value)| *value);
        let entity = match (dimensions.next(), dimensions.next()) {
            (Some(entity), None) => entity,
            _ => {
                return Err(invalid(
                    "every intercompany entry leg must name exactly one legal entity",
                ));
            }
        };
        entities.push(entity);
        let totals = unit_totals.entry((entity, leg.unit)).or_default();
        let total = if leg.debit {
            &mut totals.0
        } else {
            &mut totals.1
        };
        *total = total
            .checked_add(leg.mantissa)
            .ok_or_else(|| invalid("intercompany per-entity total overflow"))?;
        if fx_valued {
            let Some((bu, bamt)) = detail.base_amount else {
                return Err(invalid(
                    "FX-valued intercompany entries require base_amount on every leg",
                ));
            };
            if Some(bu) != base_unit || bamt < 0 || (leg.unit == bu && bamt != leg.mantissa) {
                return Err(invalid(
                    "FX-valued intercompany entry leg base_amount violates unit or par invariant",
                ));
            }
            let btotals = base_totals.entry(entity).or_default();
            let btotal = if leg.debit {
                &mut btotals.0
            } else {
                &mut btotals.1
            };
            *btotal = btotal
                .checked_add(bamt)
                .ok_or_else(|| invalid("intercompany per-entity base total overflow"))?;
        } else if Some(leg.unit) != unit || detail.base_amount.is_some() {
            return Err(invalid(
                "native intercompany entries require one unit, nonnegative amounts and no FX valuation",
            ));
        }
    }
    if unit_totals
        .values()
        .any(|(debits, credits)| debits != credits)
        || base_totals
            .values()
            .any(|(debits, credits)| debits != credits)
    {
        return Err(invalid(
            "a complete intercompany entry must balance each legal entity",
        ));
    }
    let mut previous = None;
    let mut used = BTreeSet::new();
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let key = text(&mut r, 64, "intercompany.pair_key")?;
        let left = usize::from(r.u16("intercompany.left_leg")?);
        let right = usize::from(r.u16("intercompany.right_leg")?);
        let difference = if version == 2 {
            match r.u8("intercompany.has_difference_leg")? {
                0 => None,
                1 => Some(usize::from(r.u16("intercompany.difference_leg")?)),
                _ => return Err(invalid("invalid intercompany difference_leg tag")),
            }
        } else {
            None
        };
        if key.trim().is_empty() || previous.is_some_and(|last| last >= key) {
            return Err(invalid("pair keys must be nonempty and strictly ascending"));
        }
        previous = Some(key);
        if left >= right || right >= legs.len() || !used.insert(left) || !used.insert(right) {
            return Err(invalid(
                "pair leg ordinals must be ascending, in range and used once",
            ));
        }
        if let Some(diff) = difference
            && (diff >= legs.len() || !used.insert(diff))
        {
            return Err(invalid(
                "difference_leg ordinal must be in range and distinct from all paired legs",
            ));
        }
        let lhs = &legs[left];
        let rhs = &legs[right];
        if lhs.mantissa <= 0
            || rhs.mantissa <= 0
            || lhs.debit == rhs.debit
            || lhs.account == rhs.account
            || entities[left] == entities[right]
        {
            return Err(invalid(
                "reciprocal pairs require distinct accounts and entities, positive amounts and opposite sides",
            ));
        }
        if fx_valued {
            let (Some((_, lb)), Some((_, rb))) =
                (details[left].base_amount, details[right].base_amount)
            else {
                return Err(invalid("FX-valued pair legs lack base_amount"));
            };
            if lb <= 0 || rb <= 0 {
                return Err(invalid("FX-valued pair base amounts must be positive"));
            }
            let net = signed(lhs.debit, lb)
                .and_then(|a| signed(rhs.debit, rb).and_then(|b| a.checked_add(b)))
                .ok_or_else(|| invalid("FX-valued pair base-unit matching overflow"))?;
            match (net == 0, difference) {
                (true, None) => {}
                (false, Some(diff_idx)) => {
                    let diff = &legs[diff_idx];
                    let ok = (entities[diff_idx] == entities[left]
                        || entities[diff_idx] == entities[right])
                        && diff.account != lhs.account
                        && diff.account != rhs.account
                        && Some(diff.unit) == base_unit
                        && diff.mantissa > 0
                        && details[diff_idx].base_amount == Some((diff.unit, diff.mantissa))
                        && signed(diff.debit, diff.mantissa).and_then(|d| net.checked_add(d))
                            == Some(0);
                    if !ok {
                        return Err(invalid(
                            "intercompany difference_leg does not absorb the exact FX base-unit difference",
                        ));
                    }
                }
                _ => {
                    return Err(invalid(
                        "FX-valued pair requires difference_leg iff net base difference is non-zero",
                    ));
                }
            }
        } else if difference.is_some() || lhs.mantissa != rhs.mantissa || lhs.unit != rhs.unit {
            return Err(invalid(
                "reciprocal pairs require distinct accounts and entities, equal positive native amounts and opposite sides",
            ));
        }
        pairs.push(Pair {
            key: key.into(),
            left,
            right,
            difference,
        });
    }
    r.finish("intercompany pairs")?;
    if version == 2 && pairs.iter().all(|p| p.difference.is_none()) {
        return Err(invalid(
            "non-canonical intercompany v2 declaration without any difference_leg",
        ));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(pairs: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut bytes = 1u16.to_le_bytes().to_vec();
        bytes.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
        for (key, left, right) in pairs {
            bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
            bytes.extend_from_slice(key.as_bytes());
            bytes.extend_from_slice(&left.to_le_bytes());
            bytes.extend_from_slice(&right.to_le_bytes());
        }
        bytes
    }

    fn fixture() -> (Vec<Leg>, Vec<LegDetails>) {
        let legs = [(1, true), (2, false), (3, true), (4, false)]
            .into_iter()
            .map(|(account, debit)| Leg {
                account,
                debit,
                unit: 0,
                mantissa: 100,
            })
            .collect();
        let details = [10, 10, 20, 20]
            .into_iter()
            .map(|entity| LegDetails {
                base_amount: None,
                dimensions: vec![(1, entity)],
                settlements: Vec::new(),
            })
            .collect();
        (legs, details)
    }

    #[test]
    fn replay_checks_complete_native_pairs_and_per_entity_balance() {
        let bytes = encoded(&[("sale-1", 1, 2)]);
        let (legs, details) = fixture();
        assert!(validate_pairs(&bytes, &legs, &details).is_ok());
        for end in 0..bytes.len() {
            assert!(validate_pairs(&bytes[..end], &legs, &details).is_err());
        }
        let mut mismatched = legs.clone();
        mismatched[2].mantissa = 200;
        mismatched[3].mantissa = 200;
        assert!(validate_pairs(&bytes, &mismatched, &details).is_err());
        let mut unbalanced = details.clone();
        unbalanced[0].dimensions[0].1 = 20;
        unbalanced[3].dimensions[0].1 = 10;
        assert!(validate_pairs(&bytes, &legs, &unbalanced).is_err());
        let mut same_entity = details.clone();
        for detail in &mut same_entity {
            detail.dimensions[0].1 = 10;
        }
        assert!(validate_pairs(&bytes, &legs, &same_entity).is_err());
        for pairs in [
            vec![],
            vec![("sale-1", 0, 2)],
            vec![("sale-1", 1, 4)],
            vec![("sale-1", 2, 1)],
            vec![("sale-1", 1, 2), ("sale-2", 2, 3)],
            vec![("sale-1", 0, 3), ("sale-1", 1, 2)],
        ] {
            assert!(validate_pairs(&encoded(&pairs), &legs, &details).is_err());
        }
        let mut ambiguous = details.clone();
        ambiguous[0].dimensions.push((1, 30));
        assert!(validate_pairs(&bytes, &legs, &ambiguous).is_err());
        let mut foreign = legs.clone();
        foreign[3].unit = 1;
        assert!(validate_pairs(&bytes, &foreign, &details).is_err());
        let mut valued = details;
        valued[0].base_amount = Some((0, 100));
        assert!(validate_pairs(&bytes, &legs, &valued).is_err());
    }

    fn encoded_v2(pairs: &[(&str, u16, u16, Option<u16>)]) -> Vec<u8> {
        let mut bytes = 2u16.to_le_bytes().to_vec();
        bytes.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
        for (key, left, right, diff) in pairs {
            bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
            bytes.extend_from_slice(key.as_bytes());
            bytes.extend_from_slice(&left.to_le_bytes());
            bytes.extend_from_slice(&right.to_le_bytes());
            match diff {
                None => bytes.push(0),
                Some(d) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&d.to_le_bytes());
                }
            }
        }
        bytes
    }

    #[test]
    fn replay_checks_fx_matched_and_difference_leg_v2_pairs() {
        // Entity 10: EUR 100.00 (unit=1, base USD=110.00 unit=0)
        // Entity 20: USD 112.00 debit, USD 110.00 credit, USD 2.00 difference credit (acct 5)
        let legs = vec![
            Leg {
                account: 1,
                debit: true,
                unit: 1,
                mantissa: 10_000,
            },
            Leg {
                account: 2,
                debit: false,
                unit: 1,
                mantissa: 10_000,
            },
            Leg {
                account: 3,
                debit: true,
                unit: 0,
                mantissa: 11_200,
            },
            Leg {
                account: 4,
                debit: false,
                unit: 0,
                mantissa: 11_000,
            },
            Leg {
                account: 5,
                debit: false,
                unit: 0,
                mantissa: 200,
            },
        ];
        let details = vec![
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 10)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 10)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_200)),
                dimensions: vec![(1, 20)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 20)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 200)),
                dimensions: vec![(1, 20)],
                settlements: Vec::new(),
            },
        ];
        let v2 = encoded_v2(&[("fx-diff-1", 1, 2, Some(4))]);
        let parsed = validate_pairs(&v2, &legs, &details).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].difference, Some(4));
        // Unit IDs are wider than leg ordinals. Even with balanced base
        // amounts, two native units sharing their low 16 bits cannot net.
        let mut wide = legs.clone();
        wide[0].unit = 65_537;
        assert!(validate_pairs(&v2, &wide, &details).is_err());
        wide[1].unit = 65_537;
        assert_eq!(validate_pairs(&v2, &wide, &details).unwrap(), parsed);
        for end in 0..v2.len() {
            assert!(validate_pairs(&v2[..end], &legs, &details).is_err());
        }
        // Missing difference_leg on non-zero FX diff refuses.
        assert!(validate_pairs(&encoded(&[("fx-diff-1", 1, 2)]), &legs, &details).is_err());
        // Non-canonical v2 with all None refuses.
        assert!(
            validate_pairs(&encoded_v2(&[("fx-diff-1", 1, 2, None)]), &legs, &details).is_err()
        );
        // Wrong difference amount (off by 1) refuses.
        let mut wrong_amt = legs.clone();
        let mut wrong_det = details.clone();
        wrong_amt[3].mantissa = 11_001;
        wrong_amt[4].mantissa = 199;
        wrong_det[3].base_amount = Some((0, 11_001));
        wrong_det[4].base_amount = Some((0, 199));
        assert!(validate_pairs(&v2, &wrong_amt, &wrong_det).is_err());
        // Exact FX match (110 vs 110) passes with v1 and refuses spurious difference_leg.
        let exact_legs = vec![
            Leg {
                account: 1,
                debit: true,
                unit: 1,
                mantissa: 10_000,
            },
            Leg {
                account: 2,
                debit: false,
                unit: 1,
                mantissa: 10_000,
            },
            Leg {
                account: 3,
                debit: true,
                unit: 0,
                mantissa: 11_000,
            },
            Leg {
                account: 4,
                debit: false,
                unit: 0,
                mantissa: 11_000,
            },
        ];
        let exact_det = vec![
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 10)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 10)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 20)],
                settlements: Vec::new(),
            },
            LegDetails {
                base_amount: Some((0, 11_000)),
                dimensions: vec![(1, 20)],
                settlements: Vec::new(),
            },
        ];
        assert!(validate_pairs(&encoded(&[("fx-exact-1", 1, 2)]), &exact_legs, &exact_det).is_ok());
    }
}
