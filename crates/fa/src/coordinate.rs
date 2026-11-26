//! Bitemporal book coordinates (plan §4.8, bead `fa-zc5w`).
//!
//! Every read or write addresses a `(branch, known_at, effective)` coordinate:
//!
//! - `branch`: [`Id128::TRUNK`] for the authoritative journal, or a branch id
//!   (interim posture R-BR refuses non-trunk coordinates on direct trunk reads
//!   rather than silently reading trunk).
//! - `known_at`: [`SystemSelector`] — current head, an exact recorded
//!   [`CommitSeq`], or a UTC instant resolved strictly against journaled
//!   `TimeEvidence` ticks (never the host wall clock).
//! - `effective`: [`EffectiveSelector`] — all periods, explicit period(s),
//!   period activity, half-open civil-date range `[start, end)`, as-of stock
//!   date, fiscal year-to-date, or inception-to-date.

use fa_model::Id128;
use fa_time::DateDay;
use fgdb_types::CommitSeq;

/// Recorded-time selector of a [`Coordinate`] (plan §4.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SystemSelector {
    /// Current committed frontier of the book.
    #[default]
    Head,
    /// Exact committed prefix (`known_at <= seq`).
    AsOfSeq(CommitSeq),
    /// UTC instant in nanoseconds since Unix epoch, resolved strictly from
    /// retained `TimeEvidence` ticks (plan §7.1a; never host clock).
    AsOfTime(u64),
}

/// Effective-time selector of a [`Coordinate`] (plan §4.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EffectiveSelector {
    /// All declared periods of the book's calendar at the selected frontier.
    #[default]
    All,
    /// Stock balances through one named period's end.
    Period(String),
    /// Stock balances through the latest of the named periods.
    Periods(Vec<String>),
    /// Period movements strictly within the named periods.
    Activity(Vec<String>),
    /// Activity strictly within the half-open civil-date range `[start, end)`.
    Range { start: DateDay, end: DateDay },
    /// Stock balances through an inclusive civil date (`effective_date <= day`).
    AsOf(DateDay),
    /// Activity from the start of the fiscal year containing `day` through
    /// inclusive `day`.
    YearToDate(DateDay),
    /// Stock balances from inception through inclusive `day`.
    InceptionToDate(DateDay),
}

/// Bitemporal book coordinate `(branch, known_at, effective)` (plan §4.8).
///
/// The default coordinate is `trunk@head, All`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coordinate {
    pub branch: Id128,
    pub known_at: SystemSelector,
    pub effective: EffectiveSelector,
}

/// Alias matching plan §4.8's prose name `BookCoordinate`.
pub type BookCoordinate = Coordinate;

impl Default for Coordinate {
    fn default() -> Self {
        Self {
            branch: Id128::TRUNK,
            known_at: SystemSelector::Head,
            effective: EffectiveSelector::All,
        }
    }
}

impl Coordinate {
    /// Construct a trunk coordinate at HEAD for the given effective selector.
    #[must_use]
    pub fn trunk_head(effective: EffectiveSelector) -> Self {
        Self {
            branch: Id128::TRUNK,
            known_at: SystemSelector::Head,
            effective,
        }
    }

    /// Construct a trunk coordinate at HEAD for one named period.
    #[must_use]
    pub fn period(code: impl Into<String>) -> Self {
        Self::trunk_head(EffectiveSelector::Period(code.into()))
    }

    /// Construct a trunk coordinate at HEAD for an inclusive civil date.
    #[must_use]
    pub fn as_of(day: DateDay) -> Self {
        Self::trunk_head(EffectiveSelector::AsOf(day))
    }

    /// Construct a trunk coordinate at an explicit commit sequence.
    #[must_use]
    pub fn at_seq(seq: CommitSeq, effective: EffectiveSelector) -> Self {
        Self {
            branch: Id128::TRUNK,
            known_at: SystemSelector::AsOfSeq(seq),
            effective,
        }
    }

    /// Construct a trunk coordinate resolved at a UTC instant via journaled
    /// `TimeEvidence` ticks.
    #[must_use]
    pub fn as_of_time(utc_ns: u64, effective: EffectiveSelector) -> Self {
        Self {
            branch: Id128::TRUNK,
            known_at: SystemSelector::AsOfTime(utc_ns),
            effective,
        }
    }

    /// Return a copy of this coordinate pinned to `branch`.
    #[must_use]
    pub fn on_branch(mut self, branch: Id128) -> Self {
        self.branch = branch;
        self
    }

    /// Return a copy of this coordinate pinned to `known_at`.
    #[must_use]
    pub fn with_known_at(mut self, known_at: SystemSelector) -> Self {
        self.known_at = known_at;
        self
    }

    /// Whether this coordinate addresses the authoritative trunk branch.
    #[must_use]
    pub fn is_trunk(&self) -> bool {
        self.branch == Id128::TRUNK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_coordinate_is_trunk_head_all() {
        let coord = Coordinate::default();
        assert!(coord.is_trunk());
        assert_eq!(coord.branch, Id128::TRUNK);
        assert_eq!(coord.known_at, SystemSelector::Head);
        assert_eq!(coord.effective, EffectiveSelector::All);
    }

    #[test]
    fn coordinate_builders_preserve_selectors() {
        let day = DateDay::from_ymd(2026, 3, 31).unwrap();
        let coord = Coordinate::as_of(day)
            .with_known_at(SystemSelector::AsOfSeq(CommitSeq(42)))
            .on_branch(Id128([7; 16]));
        assert!(!coord.is_trunk());
        assert_eq!(coord.branch, Id128([7; 16]));
        assert_eq!(coord.known_at, SystemSelector::AsOfSeq(CommitSeq(42)));
        assert_eq!(coord.effective, EffectiveSelector::AsOf(day));
    }
}
