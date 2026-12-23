//! Periods: definitions, the discriminator rule, and the state machine
//! (plan §7.3). Transitions are control entries in the journal; this module
//! only decides which transitions are legal.

use core::fmt;

use crate::date::DateDay;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeriodKind {
    Normal,
    Adjustment,
    Opening,
    Closing,
    /// Precedes the book's opening date; born `Locked`; admits `Migration` only.
    Historical,
}

/// A period definition: half-open civil interval `[start, end)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodDef {
    pub code: String,
    pub fiscal_year: i32,
    pub ordinal: u16,
    pub kind: PeriodKind,
    pub start: DateDay,
    pub end: DateDay,
}

impl PeriodDef {
    pub fn contains(&self, day: DateDay) -> bool {
        day >= self.start && day < self.end
    }

    /// Chronological fiscal order, distinct from definition enumeration.
    /// Generation appends the Opening definition after normal periods, but
    /// an opening at the same boundary precedes the normal posting period.
    /// Shared year-end boundaries order Normal, Adjustment, then Closing;
    /// multiple adjustment periods retain their registered ordinal order.
    #[must_use]
    pub fn chronological_key(&self) -> (DateDay, u8, i32, u16) {
        let kind_order = match self.kind {
            PeriodKind::Opening => 0,
            PeriodKind::Normal | PeriodKind::Historical => 1,
            PeriodKind::Adjustment => 2,
            PeriodKind::Closing => 3,
        };
        (self.start, kind_order, self.fiscal_year, self.ordinal)
    }

    /// Last civil day (inclusive).
    pub fn last_day(&self) -> DateDay {
        DateDay(self.end.0.saturating_sub(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeriodState {
    Future,
    Open,
    SoftClosed,
    Closed,
    Locked,
}

impl PeriodState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Future => "Future",
            Self::Open => "Open",
            Self::SoftClosed => "SoftClosed",
            Self::Closed => "Closed",
            Self::Locked => "Locked",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "Future" => Self::Future,
            "Open" => Self::Open,
            "SoftClosed" => Self::SoftClosed,
            "Closed" => Self::Closed,
            "Locked" => Self::Locked,
            _ => return None,
        })
    }

    /// Registry tag (stable).
    pub fn tag(self) -> u8 {
        match self {
            Self::Future => 0,
            Self::Open => 1,
            Self::SoftClosed => 2,
            Self::Closed => 3,
            Self::Locked => 4,
        }
    }

    pub fn from_tag(t: u8) -> Option<Self> {
        [
            Self::Future,
            Self::Open,
            Self::SoftClosed,
            Self::Closed,
            Self::Locked,
        ]
        .into_iter()
        .find(|s| s.tag() == t)
    }
}

/// The control-entry kinds that move a period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeriodTransition {
    Open,
    SoftClose,
    Close,
    Lock,
    /// Reopen to `Open` or `SoftClosed`; requires a case per the matrix.
    Reopen {
        to: PeriodState,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransitionError {
    Illegal {
        from: PeriodState,
        transition: PeriodTransition,
    },
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Illegal { from, transition } => write!(
                f,
                "period transition {transition:?} is illegal from {from:?}"
            ),
        }
    }
}

impl core::error::Error for TransitionError {}

/// Apply a transition; the matrix of plan Appendix C's `PeriodControl` row.
pub fn transition(from: PeriodState, t: PeriodTransition) -> Result<PeriodState, TransitionError> {
    use PeriodState::*;
    let to = match (from, t) {
        (Future, PeriodTransition::Open) => Open,
        (Open, PeriodTransition::SoftClose) => SoftClosed,
        (Open, PeriodTransition::Close) | (SoftClosed, PeriodTransition::Close) => Closed,
        (Closed, PeriodTransition::Lock) => Locked,
        (SoftClosed, PeriodTransition::Reopen { to: Open }) => Open,
        (
            Closed,
            PeriodTransition::Reopen {
                to: to @ (Open | SoftClosed),
            },
        ) => to,
        (
            Locked,
            PeriodTransition::Reopen {
                to: to @ (Open | SoftClosed),
            },
        ) => to,
        _ => {
            return Err(TransitionError::Illegal {
                from,
                transition: t,
            });
        }
    };
    Ok(to)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// No period of the calendar contains the date.
    NoPeriod { day: DateDay },
    /// The named discriminator is not a period containing the date.
    BadDiscriminator {
        day: DateDay,
        named: String,
        candidates: Vec<String>,
    },
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPeriod { day } => write!(f, "no period contains {day}"),
            Self::BadDiscriminator {
                day,
                named,
                candidates,
            } => {
                write!(
                    f,
                    "`{named}` is not a period containing {day}; candidates: {}",
                    candidates.join(", ")
                )
            }
        }
    }
}

impl core::error::Error for ResolveError {}

/// Maximum periods one statement/query selector may expand to (matching the
/// offline verifier's 1..=256 statement column bound).
pub const MAX_SELECTOR_PERIODS: usize = 256;

/// What kind of period expression a user or query named (`fa-r8zg.35`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeriodSelectorKind {
    /// One explicit period code (`FY2026-P03`, `FY2026-A1`, `FY2026-CLOSE`).
    Single,
    /// One fiscal quarter (`FY2026-Q1`..`FY2026-Q4`).
    Quarter { fiscal_year: i32, quarter: u8 },
    /// One whole fiscal year (`FY2026`): all normal periods plus any
    /// adjustment periods belonging to that year.
    FiscalYear { fiscal_year: i32 },
    /// An explicit inclusive period range (`FY2026-P01..FY2026-P06`).
    Range,
}

/// Deterministic resolution of a period selector against a book's
/// [`FiscalCalendar`](crate::calendar::FiscalCalendar) (`fa-r8zg.35`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPeriodSelector {
    pub raw: String,
    pub kind: PeriodSelectorKind,
    pub calendar_id: String,
    /// Resolved period codes in chronological order.
    pub periods: Vec<String>,
    /// Subset of `periods` that are `PeriodKind::Adjustment`, in chronological
    /// order, so reports can explicitly note their inclusion.
    pub adjustment_periods: Vec<String>,
    /// Inclusive first civil day covered by the resolved periods.
    pub effective_from: DateDay,
    /// Inclusive last civil day covered by the resolved periods.
    pub effective_through: DateDay,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeriodSelectorError {
    Empty,
    InvalidSyntax {
        selector: String,
        hint: String,
    },
    UnknownFiscalYear {
        selector: String,
        fiscal_year: i32,
        detail: String,
    },
    UnknownPeriod {
        selector: String,
        period: String,
        calendar_id: String,
    },
    UnsupportedQuarter {
        selector: String,
        calendar_id: String,
        fiscal_year: i32,
        normal_period_count: usize,
        suggested_range: String,
        full_year_range: String,
    },
    ReversedRange {
        selector: String,
        start: String,
        end: String,
    },
    TooManyPeriods {
        selector: String,
        count: usize,
        limit: usize,
    },
}

impl fmt::Display for PeriodSelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "period selector must not be empty"),
            Self::InvalidSyntax { selector, hint } => {
                write!(f, "invalid period selector `{selector}`: {hint}")
            }
            Self::UnknownFiscalYear {
                selector,
                fiscal_year,
                detail,
            } => write!(
                f,
                "period selector `{selector}` names unavailable fiscal year FY{fiscal_year}: {detail}"
            ),
            Self::UnknownPeriod {
                selector,
                period,
                calendar_id,
            } => write!(
                f,
                "period selector `{selector}` names unknown period `{period}` in calendar `{calendar_id}`"
            ),
            Self::UnsupportedQuarter {
                selector,
                calendar_id,
                fiscal_year,
                normal_period_count,
                suggested_range,
                full_year_range,
            } => write!(
                f,
                "calendar `{calendar_id}` has {normal_period_count} normal periods in FY{fiscal_year}, which does not form a full year (>= 364 days) divisible into 4 equal quarters so `{selector}` is undefined; use an explicit range such as {suggested_range} instead (full year: {full_year_range})"
            ),
            Self::ReversedRange {
                selector,
                start,
                end,
            } => write!(
                f,
                "period range `{selector}` is reversed (`{start}` is after `{end}`)"
            ),
            Self::TooManyPeriods {
                selector,
                count,
                limit,
            } => write!(
                f,
                "period selector `{selector}` resolves to {count} periods, exceeding the {limit}-period bound"
            ),
        }
    }
}

impl std::error::Error for PeriodSelectorError {}

fn parse_fy_prefix(token: &str) -> Option<(i32, Option<&str>)> {
    let rest = token.strip_prefix("FY")?;
    match rest.split_once('-') {
        Some((year_str, suffix)) => {
            if year_str.is_empty() || suffix.is_empty() {
                return None;
            }
            let year = year_str.parse::<i32>().ok()?;
            Some((year, Some(suffix)))
        }
        None => {
            if rest.is_empty() {
                return None;
            }
            let year = rest.parse::<i32>().ok()?;
            Some((year, None))
        }
    }
}

fn find_single_period(
    calendar: &crate::calendar::FiscalCalendar,
    selector: &str,
    code: &str,
) -> Result<PeriodDef, PeriodSelectorError> {
    let Some((fy, Some(_))) = parse_fy_prefix(code) else {
        return Err(PeriodSelectorError::UnknownPeriod {
            selector: selector.to_string(),
            period: code.to_string(),
            calendar_id: calendar.id.clone(),
        });
    };
    let year_periods =
        calendar
            .periods_for_year(fy)
            .map_err(|err| PeriodSelectorError::UnknownFiscalYear {
                selector: selector.to_string(),
                fiscal_year: fy,
                detail: err.to_string(),
            })?;
    year_periods
        .into_iter()
        .find(|p| p.code == code)
        .ok_or_else(|| PeriodSelectorError::UnknownPeriod {
            selector: selector.to_string(),
            period: code.to_string(),
            calendar_id: calendar.id.clone(),
        })
}

fn build_resolved(
    raw: &str,
    kind: PeriodSelectorKind,
    calendar: &crate::calendar::FiscalCalendar,
    mut defs: Vec<PeriodDef>,
) -> Result<ResolvedPeriodSelector, PeriodSelectorError> {
    defs.sort_by_key(PeriodDef::chronological_key);
    defs.dedup_by(|a, b| a.code == b.code);
    if defs.len() > MAX_SELECTOR_PERIODS {
        return Err(PeriodSelectorError::TooManyPeriods {
            selector: raw.to_string(),
            count: defs.len(),
            limit: MAX_SELECTOR_PERIODS,
        });
    }
    let first = defs
        .iter()
        .map(|p| p.start)
        .min()
        .ok_or(PeriodSelectorError::Empty)?;
    let last = defs
        .iter()
        .map(|p| DateDay(p.end.0.saturating_sub(1)))
        .max()
        .ok_or(PeriodSelectorError::Empty)?;
    let adjustment_periods = defs
        .iter()
        .filter(|p| p.kind == PeriodKind::Adjustment)
        .map(|p| p.code.clone())
        .collect();
    let periods = defs.into_iter().map(|p| p.code).collect();
    Ok(ResolvedPeriodSelector {
        raw: raw.to_string(),
        kind,
        calendar_id: calendar.id.clone(),
        periods,
        adjustment_periods,
        effective_from: first,
        effective_through: last,
    })
}

/// Resolve a single period (`FY2026-P03`), fiscal year (`FY2026`), quarter
/// (`FY2026-Q1`), or explicit range (`FY2026-P01..FY2026-P06`) deterministically
/// through `calendar` (plan §7.2, §12.5, bead `fa-r8zg.35`).
///
/// - `FY<Y>` resolves to every `Normal` period and every `Adjustment` period of
///   fiscal year `Y` (excluding `Opening` and `Closing` periods so flow
///   statements remain invariant across year-end close while stock statements
///   read through the year's final day including Closing entries).
/// - `FY<Y>-Q<1..=4>` requires the fiscal year's normal-period count `n` to be
///   divisible by 4 (e.g. 12-period monthly, 4-4-5/4-5-4/5-4-4 week calendars,
///   or custom calendars with 4/8/12 periods). On a 13-period or short-year
///   calendar where `n % 4 != 0`, it refuses with the concrete `..` range to
///   use instead.
/// - `<start>..<end>` resolves to all `Normal` and `Adjustment` periods between
///   `start` and `end` inclusive in chronological order (plus `Opening` or
///   `Closing` only if explicitly named as an endpoint).
pub fn resolve_period_selector(
    calendar: &crate::calendar::FiscalCalendar,
    raw: &str,
) -> Result<ResolvedPeriodSelector, PeriodSelectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PeriodSelectorError::Empty);
    }
    // Range form: <start>..<end>
    if let Some((start_raw, end_raw)) = trimmed.split_once("..") {
        if end_raw.contains("..") || start_raw.is_empty() || end_raw.is_empty() {
            return Err(PeriodSelectorError::InvalidSyntax {
                selector: trimmed.to_string(),
                hint: "expected `<start>..<end>`, for example `FY2026-P01..FY2026-P06`".into(),
            });
        }
        let start = find_single_period(calendar, trimmed, start_raw)?;
        let end = find_single_period(calendar, trimmed, end_raw)?;
        let start_key = start.chronological_key();
        let end_key = end.chronological_key();
        if start_key > end_key {
            return Err(PeriodSelectorError::ReversedRange {
                selector: trimmed.to_string(),
                start: start.code,
                end: end.code,
            });
        }
        let mut selected = Vec::new();
        for fy in start.fiscal_year..=end.fiscal_year {
            let year_periods = calendar.periods_for_year(fy).map_err(|err| {
                PeriodSelectorError::UnknownFiscalYear {
                    selector: trimmed.to_string(),
                    fiscal_year: fy,
                    detail: err.to_string(),
                }
            })?;
            for p in year_periods {
                let key = p.chronological_key();
                if key < start_key || key > end_key {
                    continue;
                }
                let is_endpoint = p.code == start.code || p.code == end.code;
                if is_endpoint
                    || matches!(
                        p.kind,
                        PeriodKind::Normal | PeriodKind::Adjustment | PeriodKind::Historical
                    )
                {
                    selected.push(p);
                }
            }
        }
        return build_resolved(trimmed, PeriodSelectorKind::Range, calendar, selected);
    }

    // Whole fiscal year: FY<year>
    if let Some((fy, None)) = parse_fy_prefix(trimmed) {
        let year_periods = calendar.periods_for_year(fy).map_err(|err| {
            PeriodSelectorError::UnknownFiscalYear {
                selector: trimmed.to_string(),
                fiscal_year: fy,
                detail: err.to_string(),
            }
        })?;
        let selected: Vec<PeriodDef> = year_periods
            .into_iter()
            .filter(|p| matches!(p.kind, PeriodKind::Normal | PeriodKind::Adjustment))
            .collect();
        return build_resolved(
            trimmed,
            PeriodSelectorKind::FiscalYear { fiscal_year: fy },
            calendar,
            selected,
        );
    }

    // Quarter form: FY<year>-Q<n>
    if let Some((fy, Some(suffix))) = parse_fy_prefix(trimmed)
        && let Some(q_str) = suffix.strip_prefix('Q')
    {
        let Ok(q) = q_str.parse::<u8>() else {
            return Err(PeriodSelectorError::InvalidSyntax {
                selector: trimmed.to_string(),
                hint: format!("quarter must be Q1..Q4, for example `FY{fy}-Q1`"),
            });
        };
        if !(1..=4).contains(&q) {
            return Err(PeriodSelectorError::InvalidSyntax {
                selector: trimmed.to_string(),
                hint: format!("quarter must be Q1..Q4, got Q{q}; for example `FY{fy}-Q1`"),
            });
        }
        let year_periods = calendar.periods_for_year(fy).map_err(|err| {
            PeriodSelectorError::UnknownFiscalYear {
                selector: trimmed.to_string(),
                fiscal_year: fy,
                detail: err.to_string(),
            }
        })?;
        let mut normals: Vec<PeriodDef> = year_periods
            .into_iter()
            .filter(|p| p.kind == PeriodKind::Normal)
            .collect();
        normals.sort_by_key(PeriodDef::chronological_key);
        let n = normals.len();
        let normal_days: i64 = normals
            .iter()
            .map(|p| i64::from(p.end.0) - i64::from(p.start.0))
            .sum();
        if n == 0 || !n.is_multiple_of(4) || normal_days < 364 {
            let full_year_range = format!("FY{fy}");
            let suggested_range = if n >= 4 {
                let start_idx = ((usize::from(q) - 1) * n) / 4;
                let end_idx = ((usize::from(q) * n) / 4).saturating_sub(1).min(n - 1);
                format!(
                    "{}..{}",
                    normals[start_idx].code,
                    normals[end_idx.max(start_idx)].code
                )
            } else {
                match (normals.first(), normals.last()) {
                    (Some(a), Some(b)) => format!("{}..{}", a.code, b.code),
                    _ => full_year_range.clone(),
                }
            };
            return Err(PeriodSelectorError::UnsupportedQuarter {
                selector: trimmed.to_string(),
                calendar_id: calendar.id.clone(),
                fiscal_year: fy,
                normal_period_count: n,
                suggested_range,
                full_year_range,
            });
        }
        let span = n / 4;
        let start = (usize::from(q) - 1) * span;
        let selected = normals[start..start + span].to_vec();
        return build_resolved(
            trimmed,
            PeriodSelectorKind::Quarter {
                fiscal_year: fy,
                quarter: q,
            },
            calendar,
            selected,
        );
    }

    // Single period code (e.g. FY2026-P03, FY2026-A1, FY2026-OPEN, FY2026-CLOSE).
    let def = find_single_period(calendar, trimmed, trimmed)?;
    build_resolved(trimmed, PeriodSelectorKind::Single, calendar, vec![def])
}

/// Resolve an effective date to exactly one period (plan §7.3): the `Normal`
/// period by default; a special period only when named by the discriminator.
pub fn resolve_period<'a>(
    periods: &'a [PeriodDef],
    day: DateDay,
    discriminator: Option<&str>,
) -> Result<&'a PeriodDef, ResolveError> {
    let containing: Vec<&PeriodDef> = periods.iter().filter(|p| p.contains(day)).collect();
    match discriminator {
        None => containing
            .iter()
            .copied()
            .find(|p| p.kind == PeriodKind::Normal || p.kind == PeriodKind::Historical)
            .ok_or(ResolveError::NoPeriod { day }),
        Some(code) => containing
            .iter()
            .copied()
            .find(|p| p.code == code)
            .ok_or_else(|| ResolveError::BadDiscriminator {
                day,
                named: code.into(),
                candidates: containing.iter().map(|p| p.code.clone()).collect(),
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::FiscalCalendar;

    #[test]
    fn chronological_order_places_opening_before_normal_and_adjustments_before_close() {
        let calendar = FiscalCalendar::monthly("cal", 1, 2).unwrap();
        let mut periods = calendar.periods_for_year(2026).unwrap();
        periods.sort_by_key(PeriodDef::chronological_key);
        let codes: Vec<&str> = periods.iter().map(|p| p.code.as_str()).collect();
        let mut expected = vec!["FY2026-OPEN".to_string()];
        expected.extend((1..=12).map(|ordinal| format!("FY2026-P{ordinal:02}")));
        expected.extend(["FY2026-A1", "FY2026-A2", "FY2026-CLOSE"].map(str::to_string));
        assert_eq!(
            codes,
            expected.iter().map(String::as_str).collect::<Vec<_>>()
        );
        let next = calendar.periods_for_year(2027).unwrap();
        let opening = next.iter().find(|p| p.kind == PeriodKind::Opening).unwrap();
        assert!(periods.last().unwrap().chronological_key() < opening.chronological_key());
    }

    /// fa-xwv's example: December 31 belongs to normal P12 by default, and to
    /// adjustment period A1 or the closing period only when named.
    #[test]
    fn december_31_resolves_by_discriminator() {
        let cal = FiscalCalendar::monthly("cy", 1, 1).unwrap();
        let ps = cal.periods_for_year(2026).unwrap();
        let dec31 = DateDay::parse("2026-12-31").unwrap();
        assert_eq!(resolve_period(&ps, dec31, None).unwrap().code, "FY2026-P12");
        assert_eq!(
            resolve_period(&ps, dec31, Some("FY2026-A1")).unwrap().kind,
            PeriodKind::Adjustment
        );
        assert_eq!(
            resolve_period(&ps, dec31, Some("FY2026-CLOSE"))
                .unwrap()
                .kind,
            PeriodKind::Closing
        );
        let err = resolve_period(&ps, dec31, Some("FY2026-P11")).unwrap_err();
        assert!(
            matches!(err, ResolveError::BadDiscriminator { ref candidates, .. } if candidates.len() == 3),
            "{err:?}"
        );
        let jan1 = DateDay::parse("2026-01-01").unwrap();
        assert_eq!(resolve_period(&ps, jan1, None).unwrap().code, "FY2026-P01");
        assert_eq!(
            resolve_period(&ps, jan1, Some("FY2026-OPEN")).unwrap().kind,
            PeriodKind::Opening
        );
        let mid = DateDay::parse("2026-06-15").unwrap();
        assert_eq!(resolve_period(&ps, mid, None).unwrap().code, "FY2026-P06");
        assert!(resolve_period(&ps, DateDay::parse("2027-01-01").unwrap(), None).is_err());
    }

    #[test]
    fn state_machine_matches_the_matrix() {
        use PeriodState::*;
        assert_eq!(transition(Future, PeriodTransition::Open), Ok(Open));
        assert_eq!(
            transition(Open, PeriodTransition::SoftClose),
            Ok(SoftClosed)
        );
        assert_eq!(transition(SoftClosed, PeriodTransition::Close), Ok(Closed));
        assert_eq!(transition(Open, PeriodTransition::Close), Ok(Closed));
        assert_eq!(transition(Closed, PeriodTransition::Lock), Ok(Locked));
        assert_eq!(
            transition(Locked, PeriodTransition::Reopen { to: Open }),
            Ok(Open)
        );
        assert_eq!(
            transition(Closed, PeriodTransition::Reopen { to: SoftClosed }),
            Ok(SoftClosed)
        );
        assert!(transition(Future, PeriodTransition::Close).is_err());
        assert!(
            transition(Open, PeriodTransition::Lock).is_err(),
            "lock requires Closed"
        );
        assert!(transition(Locked, PeriodTransition::Open).is_err());
        assert!(transition(Open, PeriodTransition::Reopen { to: Open }).is_err());
        assert!(transition(Closed, PeriodTransition::Reopen { to: Locked }).is_err());
        for s in [Future, Open, SoftClosed, Closed, Locked] {
            assert_eq!(PeriodState::from_tag(s.tag()), Some(s));
            assert_eq!(PeriodState::from_name(s.name()), Some(s));
        }
    }

    #[test]
    fn period_selector_resolves_standard_445_5253_short_year_and_custom_calendars() {
        use crate::calendar::{CalendarKind, CustomYear, FiscalCalendar, WeekPattern, YearEndRule};
        use crate::date::Weekday;

        // 1. Standard monthly calendar with 2 adjustment periods.
        let std_cal = FiscalCalendar::monthly("std", 1, 2).unwrap();
        let fy = resolve_period_selector(&std_cal, "FY2026").unwrap();
        assert_eq!(
            fy.kind,
            PeriodSelectorKind::FiscalYear { fiscal_year: 2026 }
        );
        assert_eq!(fy.periods.len(), 14); // 12 normal + 2 adjustment, excluding OPEN/CLOSE
        assert_eq!(fy.periods[0], "FY2026-P01");
        assert_eq!(fy.periods[11], "FY2026-P12");
        assert_eq!(fy.adjustment_periods, vec!["FY2026-A1", "FY2026-A2"]);
        assert_eq!(fy.effective_from, DateDay::parse("2026-01-01").unwrap());
        assert_eq!(fy.effective_through, DateDay::parse("2026-12-31").unwrap());

        let q1 = resolve_period_selector(&std_cal, "FY2026-Q1").unwrap();
        assert_eq!(q1.periods, vec!["FY2026-P01", "FY2026-P02", "FY2026-P03"]);
        assert!(q1.adjustment_periods.is_empty());
        let q4 = resolve_period_selector(&std_cal, "FY2026-Q4").unwrap();
        assert_eq!(q4.periods, vec!["FY2026-P10", "FY2026-P11", "FY2026-P12"]);

        let h1 = resolve_period_selector(&std_cal, "FY2026-P01..FY2026-P06").unwrap();
        assert_eq!(h1.kind, PeriodSelectorKind::Range);
        assert_eq!(h1.periods.len(), 6);
        assert_eq!(h1.effective_from, DateDay::parse("2026-01-01").unwrap());
        assert_eq!(h1.effective_through, DateDay::parse("2026-06-30").unwrap());

        // Cross-year range skips Opening and Closing periods between years.
        let cross = resolve_period_selector(&std_cal, "FY2025-P11..FY2026-P02").unwrap();
        assert_eq!(
            cross.periods,
            vec![
                "FY2025-P11",
                "FY2025-P12",
                "FY2025-A1",
                "FY2025-A2",
                "FY2026-P01",
                "FY2026-P02",
            ]
        );

        // Single period still resolves directly, including Closing and Adjustment.
        assert_eq!(
            resolve_period_selector(&std_cal, "FY2026-P03")
                .unwrap()
                .periods,
            vec!["FY2026-P03"]
        );
        assert_eq!(
            resolve_period_selector(&std_cal, "FY2026-CLOSE")
                .unwrap()
                .periods,
            vec!["FY2026-CLOSE"]
        );

        // Reversed range and invalid quarter refused explicitly.
        assert!(matches!(
            resolve_period_selector(&std_cal, "FY2026-P06..FY2026-P01"),
            Err(PeriodSelectorError::ReversedRange { .. })
        ));
        assert!(matches!(
            resolve_period_selector(&std_cal, "FY2026-Q5"),
            Err(PeriodSelectorError::InvalidSyntax { .. })
        ));
        assert!(matches!(
            resolve_period_selector(&std_cal, "FY2026-P99"),
            Err(PeriodSelectorError::UnknownPeriod { .. })
        ));

        // 2. 4-4-5 week calendar has 12 normal periods -> quarters work!
        let cal_445 = FiscalCalendar {
            id: "retail-445".into(),
            kind: CalendarKind::Weeks {
                pattern: WeekPattern::W445,
                end_rule: YearEndRule::LastWeekdayOfMonth {
                    weekday: Weekday::Saturday,
                    month: 12,
                },
            },
            adjustment_periods: 1,
        };
        let q2_445 = resolve_period_selector(&cal_445, "FY2026-Q2").unwrap();
        assert_eq!(
            q2_445.periods,
            vec!["FY2026-P04", "FY2026-P05", "FY2026-P06"]
        );
        assert_eq!(
            resolve_period_selector(&cal_445, "FY2026")
                .unwrap()
                .periods
                .len(),
            13
        );

        // 3. 52/53-week 13-period calendar does NOT divide by 4 -> quarter refused naming range!
        let cal_13 = FiscalCalendar {
            id: "thirteen".into(),
            kind: CalendarKind::Week5253 {
                end_rule: YearEndRule::WeekdayNearestEnd {
                    weekday: Weekday::Saturday,
                    month: 12,
                },
            },
            adjustment_periods: 0,
        };
        let fy13 = resolve_period_selector(&cal_13, "FY2026").unwrap();
        assert_eq!(fy13.periods.len(), 13);
        let q_err = resolve_period_selector(&cal_13, "FY2026-Q1").unwrap_err();
        let msg = q_err.to_string();
        assert!(
            matches!(
                q_err,
                PeriodSelectorError::UnsupportedQuarter {
                    normal_period_count: 13,
                    ..
                }
            ) && msg.contains("FY2026-P01..FY2026-P03")
                && msg.contains("(full year: FY2026)"),
            "13-period quarter refusal must show the range and FY2026 full-year hint: {msg}"
        );

        // 4. Short first year (6 periods in FY2025, 12 in FY2026) in Custom calendar.
        let custom = FiscalCalendar {
            id: "short-start".into(),
            kind: CalendarKind::Custom {
                years: vec![
                    CustomYear::from_periods(
                        2025,
                        &[
                            (
                                DateDay::parse("2025-07-01").unwrap(),
                                DateDay::parse("2025-07-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-08-01").unwrap(),
                                DateDay::parse("2025-08-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-09-01").unwrap(),
                                DateDay::parse("2025-09-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-10-01").unwrap(),
                                DateDay::parse("2025-10-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-11-01").unwrap(),
                                DateDay::parse("2025-11-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-12-01").unwrap(),
                                DateDay::parse("2025-12-31").unwrap(),
                            ),
                        ],
                    )
                    .unwrap(),
                    CustomYear::from_periods(
                        2026,
                        &[
                            (
                                DateDay::parse("2026-01-01").unwrap(),
                                DateDay::parse("2026-03-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2026-04-01").unwrap(),
                                DateDay::parse("2026-06-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2026-07-01").unwrap(),
                                DateDay::parse("2026-09-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2026-10-01").unwrap(),
                                DateDay::parse("2026-12-31").unwrap(),
                            ),
                        ],
                    )
                    .unwrap(),
                ],
            },
            adjustment_periods: 0,
        };
        assert_eq!(
            resolve_period_selector(&custom, "FY2025")
                .unwrap()
                .periods
                .len(),
            6
        );
        assert!(matches!(
            resolve_period_selector(&custom, "FY2025-Q1"),
            Err(PeriodSelectorError::UnsupportedQuarter {
                normal_period_count: 6,
                ..
            })
        ));
        assert_eq!(
            resolve_period_selector(&custom, "FY2026-Q3")
                .unwrap()
                .periods,
            vec!["FY2026-P03"]
        );
        assert!(matches!(
            resolve_period_selector(&custom, "FY2027"),
            Err(PeriodSelectorError::UnknownFiscalYear {
                fiscal_year: 2027,
                ..
            })
        ));

        // 5. Short 8-month first year (8 % 4 == 0, but spans < 364 days) MUST refuse quarters!
        let short_eight = FiscalCalendar {
            id: "short-eight".into(),
            kind: CalendarKind::Custom {
                years: vec![
                    CustomYear::from_periods(
                        2025,
                        &[
                            (
                                DateDay::parse("2025-05-01").unwrap(),
                                DateDay::parse("2025-05-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-06-01").unwrap(),
                                DateDay::parse("2025-06-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-07-01").unwrap(),
                                DateDay::parse("2025-07-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-08-01").unwrap(),
                                DateDay::parse("2025-08-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-09-01").unwrap(),
                                DateDay::parse("2025-09-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-10-01").unwrap(),
                                DateDay::parse("2025-10-31").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-11-01").unwrap(),
                                DateDay::parse("2025-11-30").unwrap(),
                            ),
                            (
                                DateDay::parse("2025-12-01").unwrap(),
                                DateDay::parse("2025-12-31").unwrap(),
                            ),
                        ],
                    )
                    .unwrap(),
                ],
            },
            adjustment_periods: 1,
        };
        let short_err = resolve_period_selector(&short_eight, "FY2025-Q1")
            .expect_err("8-month short year (< 364 days) must refuse quarter selectors");
        assert!(
            matches!(
                &short_err,
                PeriodSelectorError::UnsupportedQuarter {
                    normal_period_count: 8,
                    full_year_range,
                    ..
                } if full_year_range == "FY2025"
            ),
            "short 8-month year must refuse with FY2025 full-year hint: {short_err}"
        );
    }
}
