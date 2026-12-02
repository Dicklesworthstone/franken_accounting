//! Prospective units-of-consumption charges on an existing unrecognized cost
//! basis. Within each estimate, round the cumulative target and take differences
//! so splitting a reading across periods preserves the cumulative charge.
use core::num::NonZeroU128;

use crate::{Amount, RoundingLaw, SignedRate};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumptionSchedule {
    estimate_cost: Amount,
    estimate_capacity: Amount,
    remaining_cost: Amount,
    remaining_capacity: Amount,
    rounding: RoundingLaw,
}

impl ConsumptionSchedule {
    pub fn new(
        cost: Amount,
        capacity: Amount,
        rounding: RoundingLaw,
    ) -> Result<Self, &'static str> {
        if cost.mantissa < 0 || capacity.mantissa <= 0 || cost.unit == capacity.unit {
            return Err(
                "opening cost must be nonnegative and capacity positive in a distinct unit",
            );
        }
        Ok(Self {
            estimate_cost: cost,
            estimate_capacity: capacity,
            remaining_cost: cost,
            remaining_capacity: capacity,
            rounding,
        })
    }

    pub fn remaining_cost(&self) -> Amount {
        self.remaining_cost
    }

    pub fn remaining_capacity(&self) -> Amount {
        self.remaining_capacity
    }

    /// A revision estimates the capacity still available at the start of this
    /// period. It applies only to the unrecognized cost at that boundary. An
    /// unchanged estimate preserves accumulated fractions. A refused reading
    /// leaves both the estimate and the previously released cost intact.
    pub fn charge(
        &mut self,
        consumed: Amount,
        revised_remaining_capacity: Option<Amount>,
    ) -> Result<Amount, &'static str> {
        let mut next = *self;
        if let Some(revised) = revised_remaining_capacity {
            if revised.unit != next.remaining_capacity.unit || revised.mantissa <= 0 {
                return Err(
                    "a revised remaining capacity must be positive in the original quantity unit",
                );
            }
            if revised != next.remaining_capacity {
                next.estimate_cost = next.remaining_cost;
                next.estimate_capacity = revised;
                next.remaining_capacity = revised;
            }
        }
        if consumed.unit != next.remaining_capacity.unit
            || consumed.mantissa < 0
            || consumed.mantissa > next.remaining_capacity.mantissa
        {
            return Err(
                "consumption must be nonnegative, in the capacity unit and within remaining capacity",
            );
        }
        next.remaining_capacity.mantissa = next
            .remaining_capacity
            .mantissa
            .checked_sub(consumed.mantissa)
            .ok_or("invalid remaining capacity")?;
        let used = next
            .estimate_capacity
            .mantissa
            .checked_sub(next.remaining_capacity.mantissa)
            .ok_or("invalid cumulative consumption")?;
        let denominator = NonZeroU128::new(next.estimate_capacity.mantissa.unsigned_abs())
            .ok_or("estimate capacity must be positive")?;
        let cumulative = next
            .estimate_cost
            .mul_signed_rate(SignedRate::new(used, denominator), next.rounding)
            .map_err(|_| "units-of-consumption charge exceeds the supported amount range")?;
        next.remaining_cost.mantissa = next
            .estimate_cost
            .mantissa
            .checked_sub(cumulative.mantissa)
            .ok_or("invalid remaining depreciable cost")?;
        let charge = Amount::new(
            next.remaining_cost.unit,
            self.remaining_cost
                .mantissa
                .checked_sub(next.remaining_cost.mantissa)
                .ok_or("invalid charge")?,
        );
        *self = next;
        Ok(charge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UnitId;

    fn money(value: i128) -> Amount {
        Amount::new(UnitId(0), value)
    }
    fn volume(value: i128) -> Amount {
        Amount::new(UnitId(1), value)
    }

    #[test]
    fn revisions_are_prospective_and_exhaustion_releases_the_residual() {
        let mut s =
            ConsumptionSchedule::new(money(1000), volume(100), RoundingLaw::HalfEven).unwrap();
        assert_eq!(s.charge(volume(25), None).unwrap(), money(250));
        assert_eq!(s.charge(volume(40), Some(volume(120))).unwrap(), money(250));
        assert_eq!(s.charge(volume(1), Some(volume(3))).unwrap(), money(167));
        assert_eq!(s.charge(volume(1), None).unwrap(), money(166));
        assert_eq!(s.charge(volume(1), None).unwrap(), money(167));
        assert_eq!(
            (s.remaining_cost(), s.remaining_capacity()),
            (money(0), volume(0))
        );
    }

    #[test]
    fn splitting_readings_or_reaffirming_an_estimate_preserves_cumulative_rounding() {
        let mut s = ConsumptionSchedule::new(money(1), volume(3), RoundingLaw::HalfEven).unwrap();
        assert_eq!(s.charge(volume(1), None).unwrap(), money(0));
        assert_eq!(s.charge(volume(1), Some(volume(2))).unwrap(), money(1));
        assert_eq!(s.charge(volume(1), None).unwrap(), money(0));
        let mut unsplit =
            ConsumptionSchedule::new(money(1), volume(3), RoundingLaw::HalfEven).unwrap();
        assert_eq!(unsplit.charge(volume(2), None).unwrap(), money(1));
    }

    #[test]
    fn refused_readings_are_atomic_and_maximum_inputs_use_wide_arithmetic() {
        let mut s =
            ConsumptionSchedule::new(money(i128::MAX), volume(i128::MAX), RoundingLaw::HalfEven)
                .unwrap();
        for (used, revision) in [
            (volume(-1), None),
            (money(1), None),
            (volume(2), Some(volume(1))),
            (volume(0), Some(volume(0))),
            (volume(1), Some(money(1))),
        ] {
            let before = s;
            assert!(s.charge(used, revision).is_err());
            assert_eq!(s, before);
        }
        assert_eq!(
            s.charge(volume(i128::MAX - 1), None).unwrap(),
            money(i128::MAX - 1)
        );
        assert_eq!(s.charge(volume(1), None).unwrap(), money(1));
        assert!(s.charge(volume(1), None).is_err());
        assert!(ConsumptionSchedule::new(money(-1), volume(1), RoundingLaw::HalfEven).is_err());
        assert!(ConsumptionSchedule::new(money(1), volume(0), RoundingLaw::HalfEven).is_err());
    }
}
