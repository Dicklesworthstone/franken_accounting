//! Straight-line service revenue across actual days in the book's normal fiscal
//! periods. The caller establishes the funding source and the service term.
use core::num::NonZeroU128;

use fa_money::bounded::{Amount, RoundingLaw, SignedRate};
use fa_time::{DateDay, PeriodDef, PeriodKind};

pub const MAX_SERVICE_PERIODS: usize = 1200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRelease {
    pub period: String,
    pub start: DateDay,
    /// Exclusive service boundary.
    pub end: DateDay,
    pub days: i64,
    pub charge: Amount,
    pub remaining: Amount,
}

/// Round cumulative earned consideration, then take period differences. The
/// final earned target equals the funded amount even for fractions of a cent.
pub fn daily_releases(
    funded: Amount,
    start: DateDay,
    end: DateDay,
    rounding: RoundingLaw,
    calendar: impl IntoIterator<Item = PeriodDef>,
) -> Result<Vec<ServiceRelease>, &'static str> {
    let days = |a: DateDay, b: DateDay| i64::from(b.0) - i64::from(a.0);
    let length = days(start, end);
    if length <= 0 || funded.mantissa <= 0 {
        return Err("service needs a positive term and positive funded amount");
    }
    let denominator =
        NonZeroU128::new(u128::from(length.unsigned_abs())).ok_or("service term is empty")?;
    let mut periods: Vec<_> = calendar
        .into_iter()
        .filter(|p| p.kind == PeriodKind::Normal && p.start < end && start < p.end)
        .take(MAX_SERVICE_PERIODS + 1)
        .collect();
    if periods.len() > MAX_SERVICE_PERIODS {
        return Err("service term exceeds 1200 normal fiscal periods");
    }
    periods.sort_by_key(|p| p.start);
    let mut rows = Vec::with_capacity(periods.len());
    let mut cursor = start;
    let mut recognized = 0;
    for period in periods {
        let first = period.start.max(start);
        let until = period.end.min(end);
        if first != cursor || until <= first {
            return Err("normal fiscal periods must cover the service dates exactly once");
        }
        let rate = SignedRate::new(i128::from(days(start, until)), denominator);
        let target = funded
            .mul_signed_rate(rate, rounding)
            .map_err(|_| "service allocation exceeds the amount range")?
            .mantissa;
        rows.push(ServiceRelease {
            period: period.code,
            start: first,
            end: until,
            days: days(first, until),
            charge: Amount::new(funded.unit, target - recognized),
            remaining: Amount::new(funded.unit, funded.mantissa - target),
        });
        recognized = target;
        cursor = until;
    }
    if cursor != end {
        return Err("materialize every normal fiscal period covering the service dates");
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::UnitId;

    fn date(s: &str) -> DateDay {
        DateDay::parse(s).unwrap()
    }

    fn period(code: &str, start: DateDay, end: DateDay) -> PeriodDef {
        PeriodDef {
            code: code.into(),
            fiscal_year: 2024,
            ordinal: 1,
            kind: PeriodKind::Normal,
            start,
            end,
        }
    }

    #[test]
    fn partial_periods_follow_real_leap_days_and_exhaust_original_funding() {
        let s = date("2024-02-28");
        let e = date("2024-03-02");
        let feb = period("Feb", date("2024-02-01"), date("2024-03-01"));
        let mar = period("Mar", date("2024-03-01"), date("2024-04-01"));
        let mut adjustment = feb.clone();
        adjustment.kind = PeriodKind::Adjustment;
        let rows = daily_releases(
            Amount::new(UnitId(0), 100),
            s,
            e,
            RoundingLaw::HalfEven,
            [mar, feb, adjustment],
        )
        .unwrap();
        assert_eq!(
            (
                rows[0].days,
                rows[0].charge.mantissa,
                rows[0].remaining.mantissa
            ),
            (2, 67, 33)
        );
        assert_eq!(
            (
                rows[1].days,
                rows[1].charge.mantissa,
                rows[1].remaining.mantissa
            ),
            (1, 33, 0)
        );
    }

    #[test]
    fn split_ties_use_cumulative_rounding_and_maximum_amounts_conserve_basis() {
        let a = period("a", DateDay(0), DateDay(1));
        let b = period("b", DateDay(1), DateDay(2));
        for (funding, first) in [(1, 0), (3, 2), (i128::MAX, i128::MAX / 2 + 1)] {
            let rows = daily_releases(
                Amount::new(UnitId(0), funding),
                DateDay(0),
                DateDay(2),
                RoundingLaw::HalfEven,
                [a.clone(), b.clone()],
            )
            .unwrap();
            assert_eq!(rows[0].charge.mantissa, first);
            assert_eq!(rows[1].charge.mantissa, funding - first);
            for law in RoundingLaw::ALL {
                let rows = daily_releases(
                    Amount::new(UnitId(0), funding),
                    DateDay(0),
                    DateDay(2),
                    law,
                    [a.clone(), b.clone()],
                )
                .unwrap();
                assert_eq!(rows[0].charge.mantissa + rows[1].charge.mantissa, funding);
                assert_eq!(rows[1].remaining.mantissa, 0);
            }
        }
    }

    #[test]
    fn gaps_overlaps_missing_periods_and_overlong_terms_refuse() {
        let p = |a, b| period("p", DateDay(a), DateDay(b));
        let calc = |periods| {
            daily_releases(
                Amount::new(UnitId(0), 17),
                DateDay(1),
                DateDay(4),
                RoundingLaw::HalfEven,
                periods,
            )
        };
        for invalid in [
            vec![],
            vec![p(1, 2)],
            vec![p(1, 2), p(3, 4)],
            vec![p(1, 3), p(2, 4)],
            vec![p(1, 4); MAX_SERVICE_PERIODS + 1],
        ] {
            assert!(calc(invalid).is_err());
        }
        assert!(
            daily_releases(
                Amount::new(UnitId(0), 0),
                DateDay(1),
                DateDay(2),
                RoundingLaw::HalfEven,
                [p(1, 2)]
            )
            .is_err()
        );
        assert!(
            daily_releases(
                Amount::new(UnitId(0), 17),
                DateDay(1),
                DateDay(1),
                RoundingLaw::HalfEven,
                [p(1, 2)]
            )
            .is_err()
        );
    }
}
