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

/// Select the unpaid part of a full-term calculation through an inclusive
/// fiscal period. Callers authenticate the live applications against the
/// original contract and accounts before passing their periods and amounts.
/// Applications in one atomic commit can arrive in any entry-ID order.
pub fn releases_due_through<'a>(
    schedule: &'a [ServiceRelease],
    through: &str,
    posted: &[(String, i128)],
) -> Result<&'a [ServiceRelease], &'static str> {
    let last = schedule
        .iter()
        .position(|row| row.period == through)
        .ok_or("the selected period is outside the service term")?;
    let first = first_unreleased(schedule, posted)?
        .filter(|index| *index <= last)
        .ok_or("no unpaid service revenue is due through the selected period")?;
    Ok(&schedule[first..=last])
}

/// Reconcile the live posting history to the full calculated schedule.
/// A completely released term is a valid history and has no next charge.
pub fn first_unreleased(
    schedule: &[ServiceRelease],
    posted: &[(String, i128)],
) -> Result<Option<usize>, &'static str> {
    if posted.len() > schedule.len() {
        return Err("more applications than scheduled periods");
    }
    let mut prior = std::collections::BTreeMap::new();
    for (period, amount) in posted {
        if *amount <= 0 || prior.insert(period.as_str(), *amount).is_some() {
            return Err("each earned period requires one positive release");
        }
    }
    let mut first = None;
    for (index, row) in schedule.iter().enumerate() {
        if row.charge.mantissa == 0 {
            continue;
        }
        match prior.remove(row.period.as_str()) {
            Some(amount) if amount != row.charge.mantissa => {
                return Err("posted service revenue differs from the cumulative schedule");
            }
            Some(_) if first.is_some() => {
                return Err("a missing earlier service release must be reconciled first");
            }
            Some(_) => {}
            None if first.is_none() => first = Some(index),
            None => {}
        }
    }
    if !prior.is_empty() {
        return Err("funding has an application outside the nonzero service releases");
    }
    Ok(first)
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
    fn progressive_releases_use_the_original_basis_and_require_a_contiguous_prefix() {
        let calendar = (0..4).map(|i| period(&format!("p{i}"), DateDay(i), DateDay(i + 1)));
        let schedule = daily_releases(
            Amount::new(UnitId(0), 101),
            DateDay(0),
            DateDay(4),
            RoundingLaw::HalfEven,
            calendar,
        )
        .unwrap();
        let paid = [("p1".to_string(), 25), ("p0".to_string(), 25)];
        let next = releases_due_through(&schedule, "p2", &paid).unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].charge.mantissa, 26);
        assert_eq!(next[0].remaining.mantissa, 25);
        assert_eq!(
            releases_due_through(&schedule, "p3", &paid).unwrap(),
            &schedule[2..]
        );
        assert!(releases_due_through(&schedule, "p1", &paid).is_err());
        assert!(releases_due_through(&schedule, "p3", &paid[..1]).is_err());
        assert!(
            releases_due_through(&schedule, "p3", &[paid[1].clone(), paid[1].clone()]).is_err()
        );
        assert!(releases_due_through(&schedule, "p3", &[("p0".into(), 24)]).is_err());
        assert!(releases_due_through(&schedule, "p3", &[("outside".into(), 25)]).is_err());
        assert!(releases_due_through(&schedule, "outside", &[]).is_err());
    }

    #[test]
    fn no_posting_is_required_for_a_period_that_rounds_to_zero() {
        let schedule = daily_releases(
            Amount::new(UnitId(0), 2),
            DateDay(0),
            DateDay(3),
            RoundingLaw::HalfEven,
            (0..3).map(|i| period(&format!("p{i}"), DateDay(i), DateDay(i + 1))),
        )
        .unwrap();
        let paid = [("p0".to_string(), 1)];
        assert_eq!(first_unreleased(&schedule, &paid), Ok(Some(2)));
        assert_eq!(
            first_unreleased(&schedule, &[("p0".into(), 1), ("p2".into(), 1)]),
            Ok(None)
        );
        assert!(releases_due_through(&schedule, "p1", &paid).is_err());
        assert_eq!(
            releases_due_through(&schedule, "p2", &paid).unwrap(),
            &schedule[2..]
        );
        assert!(releases_due_through(&schedule, "p2", &[("p1".into(), 1)]).is_err());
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
