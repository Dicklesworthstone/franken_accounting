//! Entries that hold foreign money without its value in the book's own
//! currency (plan §5.2, bead `fa-r8zg.32`).
//!
//! No new entry is admitted without the value (`FA-REF-222`), but an older
//! book, or a migration whose rates the old system did not keep, may hold one.
//! Everything that reads amounts in the book's currency (functional reports,
//! groups, the year-end close) decides here which legs are money at all, which
//! entries cancel each other at any rate, and what a refusal says.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{Entry, EntryClass, LegPayload, SupersessionKind};
use fa_money::{Unit, UnitId, UnitKind, UnitRegistry};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::genesis::BookSpec;
use crate::refusal::{Refusal, code, exit};

/// How a registered unit kind takes part in amounts of the book's currency.
/// Exhaustive with no default arm, so a new `UnitKind` forces an explicit
/// accounting decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionalUnitRole {
    /// ISO 4217 currency (`Currency`): the book's own, or one that carries a
    /// retained functional `base_amount` (unless its entry is cancelled by its
    /// exact reversal inside the range).
    Monetary,
    /// Non-currency quantity (`Share`, `Time`, `Count`, `Commodity`, `Custom`,
    /// including BTC/ETH registered as `commodity`): left out of money totals
    /// and listed under `excluded_quantity_units`.
    Quantity,
}

/// The role of a unit kind.
#[must_use]
pub const fn unit_functional_role(kind: UnitKind) -> FunctionalUnitRole {
    match kind {
        UnitKind::Currency { .. } => FunctionalUnitRole::Monetary,
        UnitKind::Share
        | UnitKind::Time
        | UnitKind::Count
        | UnitKind::Commodity
        | UnitKind::Custom => FunctionalUnitRole::Quantity,
    }
}

fn is_exact_leg_negation(orig: &[LegPayload], rev: &[LegPayload]) -> bool {
    orig.len() == rev.len()
        && orig.iter().zip(rev.iter()).all(|(a, b)| {
            a.account_ref == b.account_ref
                && a.side == b.side.flipped()
                && a.amount == b.amount
                && a.base_amount == b.base_amount
                && a.dimension_set == b.dimension_set
        })
}

/// Whether the entry has a leg in another currency than the book's without its
/// value.
#[must_use]
pub fn has_unvalued_foreign_money(spec: &BookSpec, units: &UnitRegistry, entry: &Entry) -> bool {
    entry.proposal.legs.iter().any(|leg| {
        leg.base_amount.is_none()
            && leg.amount.unit != spec.base_unit
            && units
                .get(leg.amount.unit)
                .is_some_and(|u| unit_functional_role(u.kind) == FunctionalUnitRole::Monetary)
    })
}

/// The entry among `entries` that `reversal` takes back leg for leg.
fn exactly_reversed(reversal: &Entry, entries: &BTreeMap<VId, &Entry>) -> Option<VId> {
    let [reverses] = reversal.proposal.supersession.as_slice() else {
        return None;
    };
    let target = entries.get(&reverses.target.vid)?;
    (reversal.proposal.class == EntryClass::REVERSAL
        && reverses.kind == SupersessionKind::Reverses
        && target.entry_digest == reverses.target.entry_digest
        && is_exact_leg_negation(&target.proposal.legs, &reversal.proposal.legs))
    .then_some(reverses.target.vid)
}

/// The entries among `selected` that hold foreign money without its value and
/// cancel each other: an entry and its exact reversal come to zero at any
/// exchange rate, so a report that covers both counts neither. A reversal that
/// was itself reversed leaves its target standing, so an entry cancels once: of
/// three in a row the last still needs its value. Pairs are taken from the
/// start of each lineage, because one batch may record a reversal and what
/// takes it back under the same sequence, in either order.
#[must_use]
pub fn cancelled_pairs(
    spec: &BookSpec,
    units: &UnitRegistry,
    selected: &[(VId, &Entry)],
) -> BTreeSet<VId> {
    pairs(spec, units, selected)
        .into_iter()
        .flat_map(|(entry, reversal)| [entry, reversal])
        .collect()
}

/// The pairs of [`cancelled_pairs`]: an entry and the reversal that cancels it.
fn pairs(spec: &BookSpec, units: &UnitRegistry, selected: &[(VId, &Entry)]) -> Vec<(VId, VId)> {
    let unvalued: BTreeMap<VId, &Entry> = selected
        .iter()
        .copied()
        .filter(|(_, entry)| has_unvalued_foreign_money(spec, units, entry))
        .collect();
    let mut reversed_by = BTreeMap::new();
    let mut later = BTreeSet::new();
    for (vid, entry) in &unvalued {
        if let Some(target) = exactly_reversed(entry, &unvalued) {
            reversed_by.insert(target, *vid);
            later.insert(*vid);
        }
    }
    let mut pairs = Vec::new();
    for start in unvalued.keys().filter(|vid| !later.contains(vid)) {
        let mut standing = Some(*start);
        while let Some(entry) = standing
            && let Some(reversal) = reversed_by.get(&entry)
        {
            pairs.push((entry, *reversal));
            standing = reversed_by.get(reversal).copied();
        }
    }
    pairs
}

/// How one reading treats the entries it covers that hold foreign money
/// without its value.
#[derive(Default)]
pub struct UnvaluedPairs {
    /// Each with its exact opposite, which the reading covers too: no amount.
    cancelled: BTreeSet<VId>,
    /// Refused, although the book holds the entry that cancels it: the reading
    /// covers one of the two, and the refusal names the other. A reversal of a
    /// pair that already cancels stands for itself and can be replaced.
    split: BTreeMap<VId, VId>,
}

impl UnvaluedPairs {
    /// `covered` are the entries whose legs the reading counts, and `book` those
    /// that stand in the book. `book` may leave out entries without unvalued
    /// foreign money.
    #[must_use]
    pub fn of(
        spec: &BookSpec,
        units: &UnitRegistry,
        covered: &[(VId, &Entry)],
        book: &[(VId, Entry, CommitSeq)],
    ) -> Self {
        let cancelled = cancelled_pairs(spec, units, covered);
        let refused: BTreeSet<VId> = covered
            .iter()
            .filter(|(vid, entry)| {
                !cancelled.contains(vid) && has_unvalued_foreign_money(spec, units, entry)
            })
            .map(|(vid, _)| *vid)
            .collect();
        let mut split = BTreeMap::new();
        if !refused.is_empty() {
            let covered: BTreeSet<VId> = covered.iter().map(|(vid, _)| *vid).collect();
            let book: Vec<(VId, &Entry)> =
                book.iter().map(|(vid, entry, _)| (*vid, entry)).collect();
            for (entry, reversal) in pairs(spec, units, &book) {
                for (half, other) in [(entry, reversal), (reversal, entry)] {
                    if refused.contains(&half) && !covered.contains(&other) {
                        split.insert(half, other);
                    }
                }
            }
        }
        Self { cancelled, split }
    }

    /// Whether the entry's unvalued legs count as zero in this reading.
    #[must_use]
    pub fn cancels(&self, entry: VId) -> bool {
        self.cancelled.contains(&entry)
    }

    /// The exact opposite that this reading does not cover.
    #[must_use]
    pub fn opposite(&self, entry: VId) -> Option<VId> {
        self.split.get(&entry).copied()
    }
}

/// How to enter amounts in `foreign` that stand in one entry with legs of a
/// quantity, such as a share purchase paid in euros: a rate values an entry
/// whole, and a quantity has none. A clause to add to the way out of a refusal;
/// empty when `legs` move only money.
#[must_use]
pub fn legs_without_rate(
    legs: impl IntoIterator<Item = UnitId>,
    foreign: &Unit,
    (base_unit, units): (UnitId, &UnitRegistry),
) -> String {
    let quantity = legs
        .into_iter()
        .filter_map(|unit| units.get(unit))
        .find(|unit| unit_functional_role(unit.kind) == FunctionalUnitRole::Quantity);
    let Some(quantity) = quantity.map(Unit::spelling) else {
        return String::new();
    };
    let own = units
        .get(base_unit)
        .map_or_else(|| "the book's currency".into(), Unit::spelling);
    format!(
        " ({quantity} has no rate: enter the {} amounts alone, and what moves in {quantity} as another entry, shares together with their cost in {own})",
        foreign.spelling()
    )
}

/// What cannot be done in the book's currency while the entry has no value.
#[derive(Clone, Copy, Debug)]
pub enum UnvaluedReading {
    Report,
    YearEndClose { fiscal_year: i32 },
    Revaluation { through: DateDay },
}

/// The refusal of a report or a close in the book's own currency that covers
/// foreign money without its value: which entry, and what makes it possible.
/// `opposite` is an entry that takes this one back exactly, or is taken back by
/// it, and that the reading does not cover.
#[must_use]
pub fn unvalued_refusal(
    reading: UnvaluedReading,
    (vid, entry): (VId, &Entry),
    (ordinal, unit): (usize, &Unit),
    (base_unit, units): (UnitId, &UnitRegistry),
    opposite: Option<VId>,
) -> Refusal {
    const RATE: &str = "retain the rate of its day with `fa fx rate add --from-json <rate.json>`";
    const FX: &str = r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}"#;
    let vid = format!("{:032x}", vid.0);
    let foreign = unit.spelling();
    let own = units
        .get(base_unit)
        .map_or_else(|| "its own currency".into(), Unit::spelling);
    let what = format!(
        "entry {vid} leg {ordinal} is in {foreign} and carries no value in {own}, the book's currency"
    );
    let opposite = opposite.map(|opposite| format!("{:032x}", opposite.0));
    let message = match (reading, &opposite) {
        (UnvaluedReading::Report, None) => {
            format!("{what}, so no report in {own} can cover it")
        }
        (UnvaluedReading::Report, Some(opposite)) => format!(
            "{what}; entry {opposite} is its exact opposite, and this report covers only one of the two"
        ),
        (UnvaluedReading::YearEndClose { fiscal_year }, None) => {
            format!("year-end close: {what}, so FY{fiscal_year} cannot be closed")
        }
        (UnvaluedReading::YearEndClose { fiscal_year }, Some(opposite)) => format!(
            "year-end close: {what}; entry {opposite} is its exact opposite, but it is dated outside FY{fiscal_year}"
        ),
        (UnvaluedReading::Revaluation { through }, None) => {
            format!("{what}, so its account cannot be revalued as of {through}")
        }
        (UnvaluedReading::Revaluation { through }, Some(opposite)) => format!(
            "{what}; entry {opposite} is its exact opposite, but it is dated after {through}, the day of the revaluation"
        ),
    };
    let alone = legs_without_rate(
        entry.proposal.legs.iter().map(|leg| leg.amount.unit),
        unit,
        (base_unit, units),
    );
    let fix = match (reading, &opposite) {
        (UnvaluedReading::Report, Some(opposite)) => format!(
            "choose a range that covers both, where they count as zero at any rate; `fa entry show {opposite}` shows the date of the other"
        ),
        (UnvaluedReading::Revaluation { .. }, Some(opposite)) => format!(
            "revalue the account for a later period, which covers both, where they count as zero at any rate; `fa entry show {opposite}` shows the date of the other"
        ),
        // The one reversal an entry can have is recorded, in another year.
        (UnvaluedReading::YearEndClose { .. }, Some(_)) => format!(
            "an entry is taken back only once, so nothing recorded now gives either of the two its value, and this book cannot close both of their years: keep the books in a new book and enter the {foreign} amounts there with the rates of their days, {FX} in each entry's intent; in this book a report that covers both entries counts them as zero"
        ),
        _ if entry.proposal.class == EntryClass::PENDING => format!(
            "void the hold with `fa resolve --intent <resolution.json> --yes`, {RATE}, then enter the hold again with {FX} in its intent{alone}; `fa entry show {vid}` shows its amounts"
        ),
        // Its period is Locked for good, and the reversal law admits no
        // migrated target.
        _ if entry.proposal.class == EntryClass::MIGRATION => format!(
            "a finished import cannot be changed: import the old books again into a new book, with {FX} in the intent of `fa migrate stage` or `fa migrate import` (`fa migrate --help` shows both){alone}; in this book `fa tb` without --functional reports the entry in {foreign}"
        ),
        _ => format!(
            "{RATE}, then record the entry again with it: `fa replace {vid} --reason <name> --intent <corrected.json>` with {FX} in the corrected entry{alone}; `fa entry show {vid}` shows its amounts. If its month is Locked, date both halves on one day of a later open month (of the same fiscal year if the entry has income or expense), with `--effective <YYYY-MM-DD>` and the same `effective_date` in the corrected entry, and take the rate of that day"
        ),
    };
    let refusal = Refusal::new(
        code::FOREIGN_UNVALUED,
        exit::REFUSAL,
        message,
        "plan §5.2 (every monetary leg in another currency carries its value in the book's own currency; an entry and its exact reversal come to zero at any rate)",
        fix,
    )
    .at("entry", vid)
    .at("leg", ordinal)
    .at("unit", foreign)
    .at("base_unit", own);
    match opposite {
        Some(opposite) => refusal.at("opposite", opposite),
        None => refusal,
    }
}
