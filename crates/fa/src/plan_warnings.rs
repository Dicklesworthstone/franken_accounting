//! Dry-run warnings (plan §5.1's dry run; bead fa-d5un): what journal-entry
//! testing would later flag about a planned entry, said while its preparer
//! can still change it. A warning is data. It never refuses, and it never
//! changes the plan, its certificate or any amount.
//!
//! Only a preparer's own entries are judged (`Original` and `Adjusting`);
//! derived entries such as closings, revaluations and reversals are not.
//! Everything is read at the plan's snapshot, in work bounded by the plan's
//! legs and by the entries of the periods near its date, never by the book:
//! - `RoundAmount`: legs whose magnitude is a nonzero whole multiple of
//!   `10^round_power` units, with `jet.round_amounts`' registered default.
//! - `SoftClosedPeriod`: the entry posts into a SoftClosed period, which
//!   `jet.post_closing` flags once it is recorded.
//! - `PossibleDuplicate`: a live posting entry with the same legs (account,
//!   side, unit, amount and dimensions, so the same parties) effective at
//!   most `window_days` days away, `duplicates.same_same_different`'s
//!   registered default. Each such entry is cited. An entry that is reversed,
//!   in the book or beside the planned one, does not count. Reading other
//!   entries needs a capability that reads the whole book; without one, this
//!   check does not run and is reported as unchecked.
//! - `CutoffDrift`: the entry's document date lies outside the period its
//!   effective date posts to. The plan's `cutoff_tolerance_days` has no
//!   registered value, so a drift within one period is not judged.
//! - `UnusualAccount`: dry-run analogue of `jet.unusual_preparers`
//!   (`max_preparer_count`, `min_account_entries`), bounded per touched
//!   account to at most `MAX_UNUSUAL_ACCOUNT_LEG_SCAN` legs at the plan
//!   snapshot. Requires current whole-book read authority; without it, or
//!   when a touched account exceeds the scan bound, reported as unchecked.
//! - Thresholds are emitted as replayable [`fa_policy::DecisionCard`]s with
//!   pinned `registry_default` fallbacks under the book's enforced policy
//!   epoch.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};

use asupersync::fs::Vfs;
use fa_intents::PostPlan;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::rows::{proposal_vid, reversal_vid};
use fa_journal::{KernelError, PeriodRow};
use fa_model::entry::{
    ASSET_CHARGE_EXTENSION, ASSET_DISPOSAL_EXTENSION, ASSET_IMPAIRMENT_EXTENSION,
    EXTERNAL_SUBLEDGER_EXTENSION, LOT_DISPOSAL_EXTENSION,
};
use fa_model::symbols::{label, relation};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, LegPayload, SupersessionKind};
use fa_money::{Amount, Side};
use fa_policy::{Capability, DecisionCard, Reach, decide_lantern_threshold};
use fa_time::{DateDay, PeriodState};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError};

/// Maximum number of legs scanned on one touched account for the dry-run
/// `UnusualAccount` check so dry runs remain strictly bounded.
pub const MAX_UNUSUAL_ACCOUNT_LEG_SCAN: usize = 2048;

/// What a dry run noticed (plan §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanWarningKind {
    RoundAmount,
    SoftClosedPeriod,
    PossibleDuplicate,
    CutoffDrift,
    UnusualAccount,
}

impl PlanWarningKind {
    /// The plan's name for it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RoundAmount => "RoundAmount",
            Self::SoftClosedPeriod => "SoftClosedPeriod",
            Self::PossibleDuplicate => "PossibleDuplicate",
            Self::CutoffDrift => "CutoffDrift",
            Self::UnusualAccount => "UnusualAccount",
        }
    }
}

/// Replayable threshold decision card emitted for one dry-run warning rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanDecisionCard {
    pub procedure: String,
    pub policy_epoch: [u8; 32],
    pub card: DecisionCard,
    pub digest: [u8; 32],
}

/// One warning about a planned entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanWarning {
    pub kind: PlanWarningKind,
    /// The planned legs it concerns, ascending.
    pub legs: Vec<u16>,
    /// The recorded entries it cites, ascending by vid.
    pub entries: Vec<VId>,
    /// What was noticed and what to check, in one sentence.
    pub message: String,
}

/// Every warning about one plan, and the checks that did not run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanWarnings {
    /// In kind order.
    pub warnings: Vec<PlanWarning>,
    /// Each check that did not run, with why.
    pub unchecked: Vec<(PlanWarningKind, String)>,
    /// Deterministic, replayable threshold decision cards with pinned
    /// `registry_default` fallbacks.
    pub decision_cards: Vec<PlanDecisionCard>,
}

/// Structured refusal (`FA-REF-213`, exit 3) when an Agent-profile or
/// Agent-operator posting triggers `PossibleDuplicate` without an explicit
/// `--allow-duplicate <reason>` opt-in (plan §10.4; bead fa-d5un).
#[must_use]
pub fn possible_duplicate_refusal(similar: &SimilarMember) -> Refusal {
    let nearest = similar
        .nearest
        .map_or_else(|| "<vid>".to_string(), |vid| format!("{:032x}", vid.0));
    Refusal::new(
        code::POSSIBLE_DUPLICATE,
        exit::REFUSAL,
        format!(
            "possible duplicate entry detected without --allow-duplicate: {}",
            similar.message
        ),
        "plan §10.4; fa-d5un (possible duplicate posting requires explicit --allow-duplicate <reason> opt-in)",
        // No posting command here: a command that a fix names is offered to
        // agents as their next call.
        format!(
            "inspect the cited entry with `fa entry show {nearest}`; if this records the same event, reuse its idempotency key; if it is a distinct event, repeat this command with `--allow-duplicate <reason>` (over MCP, the field `allow_duplicate`)"
        ),
    )
}

/// The preparer-authored classes the warnings judge.
fn judged(class: EntryClass) -> bool {
    class == EntryClass::ORIGINAL || class == EntryClass::ADJUSTING
}

/// A leg as duplicate matching compares it: everything but its memo,
/// valuation and applications.
type LegKey = (VId, bool, u32, i128, Vec<(u32, VId)>);

fn leg_keys(legs: &[LegPayload]) -> Vec<LegKey> {
    let mut keys: Vec<LegKey> = legs
        .iter()
        .map(|leg| {
            (
                leg.account_ref,
                leg.side == Side::Debit,
                leg.amount.unit.0,
                leg.amount.mantissa,
                leg.dimension_set.clone(),
            )
        })
        .collect();
    keys.sort();
    keys
}

fn corrupt(what: &str) -> BookError {
    BookError::Kernel(KernelError::Corrupt(what.into()))
}

fn ordinal(i: usize) -> Result<u16, BookError> {
    u16::try_from(i).map_err(|_| corrupt("a planned leg ordinal exceeds u16"))
}

fn round_amounts(
    proposal: &EntryPayload,
    book: &BookContext,
) -> Result<(Option<PlanWarning>, u32), BookError> {
    let power = fa_lantern::Params::defaults("jet.round_amounts")?.get_u32("round_power")?;
    let factor = 10i128
        .checked_pow(power)
        .ok_or_else(|| corrupt("the registered round_power overflows"))?;
    let mut legs = Vec::new();
    let mut bases = BTreeSet::new();
    for (i, leg) in proposal.legs.iter().enumerate() {
        let unit = book
            .units
            .get(leg.amount.unit)
            .ok_or_else(|| corrupt("a planned leg names an unregistered unit"))?;
        // A very high-scale unit whose 10^round_power threshold exceeds i128
        // cannot match any representable i128 mantissa; skip it without
        // aborting evaluation on adjacent legs.
        let Some(step) = unit.one().checked_mul(factor) else {
            continue;
        };
        let m = leg.amount.mantissa;
        if m != 0 && m.checked_rem(step) == Some(0) {
            legs.push(ordinal(i)?);
            bases.insert(Amount::new(leg.amount.unit, step).render(&book.units));
        }
    }
    if legs.is_empty() {
        return Ok((None, power));
    }
    let named: Vec<String> = legs.iter().map(u16::to_string).collect();
    let rendered_bases: Vec<String> = bases.into_iter().collect();
    Ok((
        Some(PlanWarning {
            kind: PlanWarningKind::RoundAmount,
            message: format!(
                "leg {} is a whole multiple of {} (round_power {power}): journal-entry testing flags round amounts (jet.round_amounts); check that the amount is the documented one, not an estimate",
                named.join(", "),
                rendered_bases.join(" / "),
            ),
            legs,
            entries: Vec::new(),
        }),
        power,
    ))
}

/// The entry's period as the plan certified it, at the plan's snapshot.
fn plan_period<V: Vfs + Clone>(
    db: &Database<V>,
    periods: &[PeriodRow],
    code: &str,
    at: CommitSeq,
) -> Result<Option<PeriodRow>, BookError> {
    let Some(listed) = periods.iter().find(|p| p.code == code) else {
        return Ok(None);
    };
    db.vertex_at(listed.vid, at)
        .map_err(KernelError::from)?
        .map(|row| PeriodRow::decode(&row))
        .transpose()
        .map_err(BookError::from)
}

/// What the reversals among entries that are about to be posted reverse.
#[derive(Default)]
struct PlannedReversals(BTreeSet<VId>);

impl PlannedReversals {
    /// Those among `entries` that are not recorded at `at` yet.
    fn among<'a, V: Vfs + Clone>(
        db: &Database<V>,
        entries: impl IntoIterator<Item = &'a EntryPayload>,
        at: CommitSeq,
    ) -> Result<Self, BookError> {
        let mut targets = BTreeSet::new();
        for entry in entries {
            if entry.class != EntryClass::REVERSAL {
                continue;
            }
            for link in &entry.supersession {
                if link.kind == SupersessionKind::Reverses
                    && fa_journal::post::read_entry_at(db, reversal_vid(link.target.vid), at)?
                        .is_none()
                {
                    targets.insert(link.target.vid);
                }
            }
        }
        Ok(Self(targets))
    }

    /// Whether they undo the entry `vid`. A reversal that is itself reversed
    /// undoes nothing. Its vid follows from its target, so the chain is
    /// followed in whatever order the entries come.
    fn undo(&self, vid: VId) -> bool {
        let mut undone = false;
        let mut link = vid;
        while self.0.contains(&link) {
            undone = !undone;
            link = reversal_vid(link);
        }
        undone
    }
}

/// Whether `vid` is still in force at `at`, once `planned` are posted: no
/// standing Reversal reverses it. A reversed reversal restores its target, as
/// the kernel judges it; a Replacement's target is reversed by the pair's
/// Reversal.
fn in_force<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
    planned: &PlannedReversals,
) -> Result<bool, BookError> {
    in_force_on(db, vid, at, planned, &mut BTreeSet::new())
}

fn in_force_on<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
    planned: &PlannedReversals,
    path: &mut BTreeSet<VId>,
) -> Result<bool, BookError> {
    if planned.undo(vid) {
        return Ok(false);
    }
    if !path.insert(vid) {
        return Err(corrupt("a supersession lineage cycles"));
    }
    for superseder in db
        .in_neighbours_at(vid, relation::SUPERSEDES, at)
        .map_err(KernelError::from)?
    {
        let Some((entry, _)) = fa_journal::post::read_entry_at(db, superseder, at)? else {
            continue;
        };
        let reverses = entry.proposal.class == EntryClass::REVERSAL
            && entry
                .proposal
                .supersession
                .iter()
                .any(|link| link.target.vid == vid && link.kind == SupersessionKind::Reverses);
        if reverses && in_force_on(db, superseder, at, planned, path)? {
            path.remove(&vid);
            return Ok(false);
        }
    }
    path.remove(&vid);
    Ok(true)
}

fn day_distance(lhs: DateDay, rhs: DateDay) -> u32 {
    lhs.0.abs_diff(rhs.0)
}

/// How many days apart two entries with the same legs may be and still look
/// like one event entered twice.
fn duplicate_window() -> Result<u32, BookError> {
    Ok(fa_lantern::Params::defaults("duplicates.same_same_different")?.get_u32("window_days")?)
}

/// Whether an entry with a planned one's legs could be the same event entered
/// before: it posts, and undoes nothing.
fn could_be_entered_twice(entry: &EntryPayload) -> bool {
    !entry.legs.is_empty() && !matches!(entry.class, EntryClass::REVERSAL | EntryClass::PENDING)
}

fn carries(entry: &EntryPayload, tag: u16) -> bool {
    entry.extensions.iter().any(|(carried, _)| *carried == tag)
}

/// Whether `entry` has room for the reason why it is separate. The laws that
/// derive an entry whole from its source (an external feed, a lot disposal,
/// an asset charge, disposal or impairment) admit nothing beside their own
/// record, and a posting rule computes what its entry says of its document.
/// Asking for a reason would leave no way to post such an entry.
fn has_room_for_a_reason(entry: &EntryPayload) -> bool {
    !matches!(entry.origin, EntryOrigin::Rule { .. })
        && ![
            EXTERNAL_SUBLEDGER_EXTENSION,
            LOT_DISPOSAL_EXTENSION,
            ASSET_CHARGE_EXTENSION,
            ASSET_DISPOSAL_EXTENSION,
            ASSET_IMPAIRMENT_EXTENSION,
        ]
        .into_iter()
        .any(|tag| carries(entry, tag))
}

/// What an entry says about the number of its document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberSaid {
    Given,
    DeclaredNone,
    /// It posts one batch of an external feed, which is posted once.
    FeedBatch,
    Nothing,
}

impl NumberSaid {
    fn by(entry: &EntryPayload) -> Result<Self, KernelError> {
        use fa_model::DocumentIdentity::{Numbered, Unnumbered};
        if carries(entry, EXTERNAL_SUBLEDGER_EXTENSION) {
            return Ok(Self::FeedBatch);
        }
        Ok(match entry.document_claim()?.map(|claim| claim.identity) {
            Some(Numbered { .. }) => Self::Given,
            Some(Unnumbered { .. }) => Self::DeclaredNone,
            _ => Self::Nothing,
        })
    }

    /// Whether two similar entries are told apart by what they say of their
    /// documents. Two numbers do that, and the claim law judges them; so do
    /// two batches of a feed. Two entries that say nothing of a document leave
    /// the question to the warning. One number against none, or a document
    /// declared to have none, does not.
    fn tells_apart(self, other: Self) -> bool {
        self == other && self != Self::DeclaredNone
    }
}

/// Where an entry with a planned one's legs stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Recorded in the book, or staged in the draft the entries go to.
    Entry(VId),
    /// Earlier in the batch that is about to be posted.
    Member(usize),
}

/// An entry that posts the same legs as a planned one.
struct Twin {
    place: Place,
    on: DateDay,
    principal: VId,
    key: Vec<u8>,
    number: NumberSaid,
}

impl Twin {
    fn new(place: Place, entry: &EntryPayload) -> Result<Self, BookError> {
        Ok(Self {
            place,
            on: entry.effective_date,
            principal: entry.principal_ref,
            key: entry.idempotency_key.clone(),
            number: NumberSaid::by(entry)?,
        })
    }

    /// How many days it is from `planned`, when it can be the same event:
    /// near enough, no entry `planned` corrects, and not `planned` itself.
    fn distance(&self, planned: &EntryPayload, window: u32) -> Option<u32> {
        let days = day_distance(self.on, planned.effective_date);
        let corrected = planned
            .supersession
            .iter()
            .any(|link| self.place == Place::Entry(link.target.vid));
        let itself = self.principal == planned.principal_ref && self.key == planned.idempotency_key;
        (days <= window && !corrected && !itself).then_some(days)
    }
}

/// What is remembered of a vertex the search for twins has read once.
#[derive(Clone, Copy)]
enum Met {
    /// A register cell, or an entry that cannot be entered twice.
    NoTwin,
    /// An entry, by the hash of its legs and the day it is effective.
    Entry { legs: u64, on: DateDay },
}

/// What an open book remembers of the entries its searches for twins have
/// read, so that a post does not decode the months around it again (fa-r6ol).
///
/// A recorded entry never changes, so neither does this. It only puts entries
/// aside: different hashes mean different legs. An entry whose hash is wanted
/// is read again and compared leg by leg, and whether it is recorded, visible
/// and in force is always asked of the book. Dropping it costs time only.
#[derive(Default)]
pub(crate) struct MetEntries(BTreeMap<VId, Met>);

impl MetEntries {
    /// Whether `vid` can be put aside unread. `wanted` holds the days on which
    /// legs with each hash are planned.
    fn rules_out(&self, vid: VId, wanted: &BTreeMap<u64, BTreeSet<DateDay>>, window: u32) -> bool {
        match self.0.get(&vid) {
            None => false,
            Some(Met::NoTwin) => true,
            Some(Met::Entry { legs, on }) => wanted
                .get(legs)
                .is_none_or(|dates| !any_within(dates, *on, window)),
        }
    }
}

fn hash_of(legs: &[LegKey]) -> u64 {
    let mut hasher = DefaultHasher::new();
    legs.hash(&mut hasher);
    hasher.finish()
}

/// Whether one of `dates` is at most `window` days from `on`.
fn any_within(dates: &BTreeSet<DateDay>, on: DateDay, window: u32) -> bool {
    let days = i32::try_from(window).unwrap_or(i32::MAX);
    let first = DateDay(on.0.saturating_sub(days));
    let last = DateDay(on.0.saturating_add(days));
    dates.range(first..=last).next().is_some()
}

/// Where twins are looked for: in `periods`, at most `window` days away.
#[derive(Clone, Copy)]
struct Nearby<'a> {
    periods: &'a [PeriodRow],
    window: u32,
}

/// The live entries with the legs of any of `planned`, by those legs: those
/// recorded at `at` within the window of one, and those of `staged` that are
/// not recorded yet. What `reversals` undo is not live. The periods near them
/// are read once, however many entries are planned.
fn live_twins<V: Vfs + Clone>(
    db: &Database<V>,
    planned: &[&EntryPayload],
    staged: &[(VId, &EntryPayload)],
    reversals: &PlannedReversals,
    Nearby { periods, window }: Nearby<'_>,
    at: CommitSeq,
    met: &mut MetEntries,
) -> Result<BTreeMap<Vec<LegKey>, Vec<Twin>>, BookError> {
    let days = i32::try_from(window).unwrap_or(i32::MAX);
    let near = |period: &PeriodRow| {
        planned.iter().any(|entry| {
            let date = entry.effective_date.0;
            period.start.0 <= date.saturating_add(days) && period.end.0 > date.saturating_sub(days)
        })
    };
    // By legs: the days on which they are planned, and the entries found.
    let mut wanted: BTreeMap<Vec<LegKey>, (BTreeSet<DateDay>, Vec<Twin>)> = BTreeMap::new();
    let mut hashes: BTreeMap<u64, BTreeSet<DateDay>> = BTreeMap::new();
    for entry in planned {
        let legs = leg_keys(&entry.legs);
        hashes
            .entry(hash_of(&legs))
            .or_default()
            .insert(entry.effective_date);
        let (dates, _) = wanted.entry(legs).or_default();
        dates.insert(entry.effective_date);
    }
    for &(vid, entry) in staged {
        if could_be_entered_twice(entry)
            && !reversals.undo(vid)
            && let Some((_, found)) = wanted.get_mut(&leg_keys(&entry.legs))
            && fa_journal::post::read_entry_at(db, vid, at)?.is_none()
        {
            found.push(Twin::new(Place::Entry(vid), entry)?);
        }
    }
    let mut runs = BTreeMap::new();
    for period in periods.iter().filter(|period| near(period)) {
        for vid in db
            .in_neighbours_at(period.vid, relation::IN_PERIOD, at)
            .map_err(KernelError::from)?
        {
            if met.rules_out(vid, &hashes, window) {
                continue;
            }
            // A period's IN_PERIOD in-neighbours are its entries and its
            // materialized register cells; only entries are candidates.
            let Some(row) = db.vertex_at(vid, at).map_err(KernelError::from)? else {
                continue;
            };
            if !row.labels.contains(&label::ENTRY) {
                met.0.insert(vid, Met::NoTwin);
                continue;
            }
            let entry = fa_journal::entry_storage::decode_at(db, &row, at)?;
            if !could_be_entered_twice(&entry.proposal) {
                met.0.insert(vid, Met::NoTwin);
                continue;
            }
            let legs = leg_keys(&entry.proposal.legs);
            let on = entry.proposal.effective_date;
            let known = Met::Entry {
                legs: hash_of(&legs),
                on,
            };
            met.0.insert(vid, known);
            let Some((dates, found)) = wanted.get_mut(&legs) else {
                continue;
            };
            // Shops post the same legs all year: ask for the day before
            // following what reversed the entry.
            if any_within(dates, on, window)
                && fa_journal::migration::visible_at(db, &entry, at, &mut runs)?
                && in_force(db, vid, at, reversals)?
            {
                found.push(Twin::new(Place::Entry(vid), &entry.proposal)?);
            }
        }
    }
    Ok(wanted
        .into_iter()
        .map(|(legs, (_, found))| (legs, found))
        .collect())
}

/// How many similar entries a warning names. The count is always complete; a
/// shop that sells the same coffee all day has thousands.
const NAMED_TWINS: usize = 5;

/// `count` similar entries in words. `nearest` holds the first of them, by
/// distance in days.
fn named_twins(
    count: usize,
    nearest: &BTreeSet<(u32, DateDay, VId)>,
    any_staged: bool,
    window: u32,
) -> Option<String> {
    let &(_, on, _) = nearest.first()?;
    let named: Vec<String> = nearest
        .iter()
        .take(NAMED_TWINS)
        .map(|(_, _, vid)| format!("{:032x}", vid.0))
        .collect();
    let more = match count.saturating_sub(named.len()) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    Some(format!(
        "{count} {} entr{} with the same legs and parties, effective within {window} days (nearest {}): {}{more}",
        if any_staged {
            "recorded or staged"
        } else {
            "recorded"
        },
        if count == 1 { "y" } else { "ies" },
        on.render(),
        named.join(", "),
    ))
}

/// The dry run's `PossibleDuplicate` for `proposal`: the live entries recorded
/// at `at`, or planned beside it (`peers`), that post the same legs near its
/// date. An entry that a peer reverses again is no duplicate of anything.
fn possible_duplicates<V: Vfs + Clone>(
    db: &Database<V>,
    proposal: &EntryPayload,
    periods: &[PeriodRow],
    at: CommitSeq,
    peers: &[(VId, &EntryPayload)],
    met: &mut MetEntries,
) -> Result<Option<PlanWarning>, BookError> {
    let reversals = PlannedReversals::among(db, peers.iter().map(|(_, peer)| *peer), at)?;
    if proposal_vid(proposal).is_some_and(|own| reversals.undo(own)) {
        return Ok(None);
    }
    let window = duplicate_window()?;
    let nearby = Nearby { periods, window };
    let similar: BTreeSet<(u32, DateDay, VId)> =
        live_twins(db, &[proposal], peers, &reversals, nearby, at, met)?
            .into_values()
            .flatten()
            .filter_map(|twin| match twin.place {
                Place::Entry(vid) => Some((twin.distance(proposal, window)?, twin.on, vid)),
                Place::Member(_) => None,
            })
            .collect();
    let Some(said) = named_twins(similar.len(), &similar, !peers.is_empty(), window) else {
        return Ok(None);
    };
    let mut entries: Vec<VId> = similar.into_iter().map(|(_, _, vid)| vid).collect();
    entries.sort_unstable();
    Ok(Some(PlanWarning {
        kind: PlanWarningKind::PossibleDuplicate,
        message: format!(
            "{said}; if this records the same event, do not post it again (fa entry show <vid>)"
        ),
        legs: Vec::new(),
        entries,
    }))
}

fn build_threshold_decision_card(
    enforced_policy_epoch: [u8; 32],
    procedure: &str,
    version: u16,
    parameters: &[(String, i128)],
) -> Result<PlanDecisionCard, BookError> {
    // Population 0 selects the pinned `registry_default` fallback deterministically,
    // guaranteeing bit-for-bit replay across dry-run and lab verification.
    let card = decide_lantern_threshold(
        Some(enforced_policy_epoch),
        enforced_policy_epoch,
        procedure,
        version,
        parameters,
        0,
    );
    let digest = card
        .digest()
        .map_err(|e| corrupt(&format!("decision card digest for {procedure}: {e}")))?;
    Ok(PlanDecisionCard {
        procedure: procedure.to_string(),
        policy_epoch: enforced_policy_epoch,
        card,
        digest,
    })
}

fn unusual_accounts<V: Vfs + Clone>(
    db: &Database<V>,
    proposal: &EntryPayload,
    at: CommitSeq,
) -> Result<(Option<PlanWarning>, Option<String>, u32, u32), BookError> {
    let params = fa_lantern::Params::defaults("jet.unusual_preparers")?;
    let max_prep_count = params.get_u32("max_preparer_count")?;
    let min_acct_entries = params.get_u32("min_account_entries")?;

    let mut account_legs: BTreeMap<VId, Vec<u16>> = BTreeMap::new();
    for (idx, leg) in proposal.legs.iter().enumerate() {
        account_legs
            .entry(leg.account_ref)
            .or_default()
            .push(ordinal(idx)?);
    }

    let own: BTreeSet<VId> = proposal.supersession.iter().map(|s| s.target.vid).collect();
    let mut runs = BTreeMap::new();
    let mut flagged_legs: BTreeSet<u16> = BTreeSet::new();
    let mut flagged_accounts: Vec<(VId, u64, usize)> = Vec::new();
    let mut capped_account: Option<VId> = None;

    for (&acct, leg_ordinals) in &account_legs {
        let leg_vids = db
            .in_neighbours_at(acct, relation::POSTS_TO, at)
            .map_err(KernelError::from)?;
        if leg_vids.len() > MAX_UNUSUAL_ACCOUNT_LEG_SCAN {
            capped_account.get_or_insert(acct);
            continue;
        }
        let mut seen_entries: BTreeSet<VId> = BTreeSet::new();
        let mut total_existing: u64 = 0;
        let mut this_prep_existing: u64 = 0;
        let mut preparers: BTreeSet<VId> = BTreeSet::new();
        preparers.insert(proposal.principal_ref);

        for leg_vid in leg_vids {
            for evid in db
                .in_neighbours_at(leg_vid, relation::HAS_LEG, at)
                .map_err(KernelError::from)?
            {
                if own.contains(&evid) || !seen_entries.insert(evid) {
                    continue;
                }
                let is_entry = db
                    .vertex_at(evid, at)
                    .map_err(KernelError::from)?
                    .is_some_and(|row| row.labels.contains(&label::ENTRY));
                if !is_entry {
                    continue;
                }
                let Some((entry, _)) = fa_journal::post::read_entry_at(db, evid, at)? else {
                    continue;
                };
                if !fa_journal::migration::visible_at(db, &entry, at, &mut runs)? {
                    continue;
                }
                let candidate = &entry.proposal;
                if candidate.legs.is_empty()
                    || matches!(candidate.class, EntryClass::REVERSAL | EntryClass::PENDING)
                    || (candidate.principal_ref == proposal.principal_ref
                        && candidate.idempotency_key == proposal.idempotency_key)
                    || !in_force(db, evid, at, &PlannedReversals::default())?
                {
                    continue;
                }
                total_existing = total_existing.saturating_add(1);
                preparers.insert(candidate.principal_ref);
                if candidate.principal_ref == proposal.principal_ref {
                    this_prep_existing = this_prep_existing.saturating_add(1);
                }
            }
        }

        let total_after = total_existing.saturating_add(1);
        let this_prep_after = this_prep_existing.saturating_add(1);
        if total_after >= u64::from(min_acct_entries)
            && preparers.len() >= 2
            && this_prep_after <= u64::from(max_prep_count)
        {
            for &ord in leg_ordinals {
                flagged_legs.insert(ord);
            }
            flagged_accounts.push((acct, total_after, preparers.len()));
        }
    }

    let warning = if flagged_legs.is_empty() {
        None
    } else {
        let legs: Vec<u16> = flagged_legs.into_iter().collect();
        let named: Vec<String> = legs.iter().map(u16::to_string).collect();
        let (_, total_after, distinct_preps) = flagged_accounts[0];
        Some(PlanWarning {
            kind: PlanWarningKind::UnusualAccount,
            message: format!(
                "leg {} posts to an account this preparer rarely or never posts to ({total_after} live postings across {distinct_preps} preparers; jet.unusual_preparers max_preparer_count {max_prep_count}, min_account_entries {min_acct_entries}): check that the account and preparer are intended",
                named.join(", "),
            ),
            legs,
            entries: Vec::new(),
        })
    };

    let unchecked_reason = capped_account.map(|acct| {
        format!(
            "account {:032x} exceeds the bounded dry-run leg scan ({MAX_UNUSUAL_ACCOUNT_LEG_SCAN}); run `fa jet` to evaluate jet.unusual_preparers",
            acct.0
        )
    });
    Ok((warning, unchecked_reason, max_prep_count, min_acct_entries))
}

/// An entry to be posted, alone or as a member of a batch, that looks like
/// one that is recorded, staged in the same draft, or earlier in the batch
/// (plan §10.4; beads fa-d5un and fa-r8zg.38).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimilarMember {
    /// Its place in the batch, from 0.
    pub member: usize,
    /// The recorded or staged entry nearest to it in time.
    pub nearest: Option<VId>,
    /// The latest earlier member with the same legs and parties.
    pub earlier: Option<usize>,
    /// Whether the entry has room to say why it is separate. One that its
    /// source determines whole, such as a batch of an external feed, has none.
    pub can_give_a_reason: bool,
    /// Whether it needs a reason whoever posts it: both name a party, and a
    /// document number cannot tell them apart, because one has none.
    pub needs_reason: bool,
    /// What it looks like, in words.
    pub message: String,
}

impl SimilarMember {
    /// What `planned` looks like among `twins`, the entries with its legs.
    fn of(
        member: usize,
        planned: &EntryPayload,
        twins: &[Twin],
        any_staged: bool,
        window: u32,
    ) -> Result<Option<Self>, BookError> {
        let mut nearest = BTreeSet::new();
        let (mut entries, mut members) = (0_usize, 0_usize);
        let mut earlier = None;
        let mut told_apart = true;
        let number = NumberSaid::by(planned)?;
        for twin in twins {
            let Some(distance) = twin.distance(planned, window) else {
                continue;
            };
            told_apart &= number.tells_apart(twin.number);
            match twin.place {
                Place::Entry(vid) => {
                    entries += 1;
                    nearest.insert((distance, twin.on, vid));
                    if nearest.len() > NAMED_TWINS {
                        nearest.pop_last();
                    }
                }
                Place::Member(index) => {
                    members += 1;
                    earlier = Some((index, twin.on));
                }
            }
        }
        let mut said: Vec<String> = named_twins(entries, &nearest, any_staged, window)
            .into_iter()
            .collect();
        if let Some((index, on)) = earlier {
            said.push(format!(
                "member {index} of this batch, effective {}, has the same legs and parties{}",
                on.render(),
                match members {
                    1 => String::new(),
                    more => format!(", and so do {} earlier ones", more - 1),
                },
            ));
        }
        let can_give_a_reason = has_room_for_a_reason(planned);
        Ok((!said.is_empty()).then(|| Self {
            member,
            nearest: nearest.first().map(|(_, _, vid)| *vid),
            earlier: earlier.map(|(index, _)| index),
            can_give_a_reason,
            needs_reason: can_give_a_reason && !told_apart && names_a_party(planned),
            message: said.join("; "),
        }))
    }
}

/// Ascending `members` of a batch, with runs drawn together: `0-3, 7`.
#[must_use]
pub fn member_ranges(members: impl IntoIterator<Item = usize>) -> String {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for member in members {
        match runs.last_mut() {
            Some((_, last)) if *last + 1 == member => *last = member,
            _ => runs.push((member, member)),
        }
    }
    let named: Vec<String> = runs
        .into_iter()
        .map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        })
        .collect();
    named.join(", ")
}

/// `FA-REF-213` for a batch whose members `first` and `others` look like other
/// entries and give no reason. All of them are named, so that one corrected
/// batch answers for all.
#[must_use]
pub fn similar_members_refusal(first: &SimilarMember, others: &[&SimilarMember]) -> Refusal {
    let named =
        member_ranges(std::iter::once(first.member).chain(others.iter().map(|other| other.member)));
    let compare = first.nearest.map_or_else(
        || "compare it with the earlier member".to_string(),
        |vid| {
            format!(
                "inspect the cited entry with `fa entry show {:032x}`",
                vid.0
            )
        },
    );
    Refusal::new(
        code::POSSIBLE_DUPLICATE,
        exit::REFUSAL,
        format!(
            "possible duplicates in the batch without a reason: member {named}. Member {}: {}",
            first.member, first.message,
        ),
        "plan §10.4; fa-r8zg.38 (an entry that looks like another one says why it is separate)",
        // No posting command here: a command that a fix names is offered to
        // agents as their next call.
        format!(
            "{compare}; leave out each member that records the same event; give every other named member the field `allow_duplicate` with the reason why it is separate, and send the batch again with the same keys"
        ),
    )
    .at("member", first.member)
}

fn names_a_party(entry: &EntryPayload) -> bool {
    entry.legs.iter().any(|leg| {
        leg.dimension_set
            .iter()
            .any(|(dimension, _)| *dimension == fa_model::PARTY_DIMENSION)
    })
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// The entries among `members`, a batch or a single entry about to be
    /// posted, that look like one recorded in the book, staged in the draft
    /// they go to (`staged`), or earlier in the batch, under
    /// `duplicates.same_same_different`. `None` when `capability` may not read
    /// the whole book now, so that nothing was compared (doctrine 8).
    ///
    /// A member that is already recorded or staged is a repeated command and
    /// only finds itself. What a member or a staged entry reverses is neither
    /// judged nor found, unless that reversal is reversed too.
    pub fn similar_members(
        &self,
        cx: &PurposeContexts,
        members: &[&EntryPayload],
        capability: &Capability,
        staged: &[(VId, &EntryPayload)],
    ) -> Result<Option<Vec<SimilarMember>>, BookError> {
        // The members of a batch share one principal and one book.
        let Some(first) = members.iter().find(|member| judged(member.class)) else {
            return Ok(Some(Vec::new()));
        };
        let reads_book = fa_policy::admit_read(capability, first.principal_ref, first.book_id)
            .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
            .is_ok();
        if !reads_book {
            return Ok(None);
        }
        self.query(cx, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            let current_reader = fa_policy::current(capability, head).is_ok()
                && fa_journal::policy::capability_admitted(db, book, capability)?.is_ok();
            if !current_reader {
                return Ok(None);
            }
            let held: BTreeSet<VId> = staged.iter().map(|(vid, _)| *vid).collect();
            let peers = staged.iter().map(|(_, entry)| *entry);
            let reversals =
                PlannedReversals::among(db, members.iter().copied().chain(peers), head)?;
            let mut fresh = Vec::with_capacity(members.len());
            for member in members {
                fresh.push(match proposal_vid(member) {
                    Some(own) if could_be_entered_twice(member) => {
                        !held.contains(&own)
                            && !reversals.undo(own)
                            && fa_journal::post::read_entry_at(db, own, head)?.is_none()
                    }
                    _ => false,
                });
            }
            let planned: Vec<&EntryPayload> = members
                .iter()
                .zip(&fresh)
                .filter_map(|(member, fresh)| (*fresh && judged(member.class)).then_some(*member))
                .collect();
            if planned.is_empty() {
                return Ok(Some(Vec::new()));
            }
            let window = duplicate_window()?;
            let periods = fa_journal::genesis::list_periods(db)?;
            let nearby = Nearby {
                periods: &periods,
                window,
            };
            let mut twins = self.with_met_entries(|met| {
                live_twins(db, &planned, staged, &reversals, nearby, head, met)
            })?;
            let mut similar = Vec::new();
            for (index, (member, fresh)) in members.iter().zip(fresh).enumerate() {
                if !fresh {
                    continue;
                }
                let Some(found) = twins.get_mut(&leg_keys(&member.legs)) else {
                    continue;
                };
                if judged(member.class) {
                    let any_staged = !staged.is_empty();
                    similar.extend(SimilarMember::of(index, member, found, any_staged, window)?);
                }
                found.push(Twin::new(Place::Member(index), member)?);
            }
            Ok(Some(similar))
        })
    }

    /// The dry-run warnings about `plan`, read at its snapshot. `capability`
    /// is the one that planned it: the duplicate and unusual-account checks
    /// read other entries only when it reads the whole book, and are reported
    /// unchecked otherwise.
    pub fn plan_warnings(
        &self,
        cx: &PurposeContexts,
        plan: &PostPlan,
        capability: &Capability,
    ) -> Result<PlanWarnings, BookError> {
        let proposal = plan.proposal();
        let certificate = plan.certificate();
        let reads_book =
            fa_policy::admit_read(capability, proposal.principal_ref, proposal.book_id)
                .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
                .is_ok();
        self.query(cx, |db, book| {
            let subject = WarningSubject {
                proposal,
                period: &certificate.period,
                at: certificate.snapshot_seq,
                peers: &[],
            };
            self.with_met_entries(|met| {
                proposal_warnings(db, book, &subject, capability, reads_book, met)
            })
        })
    }

    /// Run `search` with what this handle remembers of the entries it has met.
    /// While another search holds that, `search` starts with nothing, as in a
    /// book just opened: it never waits, and finds the same.
    pub(crate) fn with_met_entries<T>(&self, search: impl FnOnce(&mut MetEntries) -> T) -> T {
        match self.met_entries.try_lock() {
            Ok(mut met) => search(&mut met),
            Err(_) => search(&mut MetEntries::default()),
        }
    }
}

/// The planned entry a dry-run check judges, and where.
pub(crate) struct WarningSubject<'a> {
    pub proposal: &'a EntryPayload,
    /// The code of the period it posts into.
    pub period: &'a str,
    /// The book state it is judged against.
    pub at: CommitSeq,
    /// The entries planned beside it, by the vid each will have.
    pub peers: &'a [(VId, &'a EntryPayload)],
}

/// What the dry run notices about one planned entry. `reads_book` says
/// whether `capability` was found to read the whole book; its expiry and
/// revocation are judged here.
pub(crate) fn proposal_warnings<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    subject: &WarningSubject<'_>,
    capability: &Capability,
    reads_book: bool,
    met: &mut MetEntries,
) -> Result<PlanWarnings, BookError> {
    let (proposal, at) = (subject.proposal, subject.at);
    let mut out = PlanWarnings::default();
    if !judged(proposal.class) {
        return Ok(out);
    }
    let epoch = fa_journal::policy::security_policy_epoch(db)?;
    let policy_oid = fa_policy::Steward::embedded()
        .map_err(|e| corrupt(&format!("steward policy: {e}")))?
        .policy_oid;
    let enforced_policy_epoch = fa_model::domain_digest(
        b"fa:plan-warnings-policy-epoch:v1",
        &[&policy_oid, &epoch.to_le_bytes()],
    );

    let (round_warn, round_power) = round_amounts(proposal, book)?;
    out.warnings.extend(round_warn);
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "jet.round_amounts",
        1,
        &[("round_power".into(), i128::from(round_power))],
    )?);

    let window_days =
        fa_lantern::Params::defaults("duplicates.same_same_different")?.get_u32("window_days")?;
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "duplicates.same_same_different",
        1,
        &[("window_days".into(), i128::from(window_days))],
    )?);

    let unusual_params = fa_lantern::Params::defaults("jet.unusual_preparers")?;
    let max_prep_count = unusual_params.get_u32("max_preparer_count")?;
    let min_acct_entries = unusual_params.get_u32("min_account_entries")?;
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "jet.unusual_preparers",
        1,
        &[
            ("max_preparer_count".into(), i128::from(max_prep_count)),
            ("min_account_entries".into(), i128::from(min_acct_entries)),
        ],
    )?);

    let periods = fa_journal::genesis::list_periods(db)?;
    let period = plan_period(db, &periods, subject.period, at)?;
    if let Some(period) = &period
        && period.state == PeriodState::SoftClosed
    {
        out.warnings.push(PlanWarning {
            kind: PlanWarningKind::SoftClosedPeriod,
            legs: Vec::new(),
            entries: Vec::new(),
            message: format!(
                "{} is SoftClosed: an entry posted after its soft close is in the post-closing population journal-entry testing reviews (jet.post_closing)",
                period.code
            ),
        });
    }
    let current_reader = if reads_book {
        let head = db.frontier().map_err(KernelError::from)?;
        fa_policy::current(capability, head).is_ok()
            && fa_journal::policy::capability_admitted(db, book, capability)?.is_ok()
    } else {
        false
    };
    if current_reader {
        out.warnings.extend(possible_duplicates(
            db,
            proposal,
            &periods,
            at,
            subject.peers,
            met,
        )?);
        let (unusual_warn, unusual_unchecked, _, _) = unusual_accounts(db, proposal, at)?;
        out.warnings.extend(unusual_warn);
        if let Some(reason) = unusual_unchecked {
            out.unchecked
                .push((PlanWarningKind::UnusualAccount, reason));
        }
    } else {
        let reason = if reads_book {
            "the capability is expired or revoked, so other entries are not read"
        } else {
            "the capability does not read the whole book, so other entries are not read"
        };
        out.unchecked
            .push((PlanWarningKind::PossibleDuplicate, reason.into()));
        out.unchecked
            .push((PlanWarningKind::UnusualAccount, reason.into()));
    }
    if let (Some(document), Some(period)) = (proposal.document_date, &period)
        && !(period.start..period.end).contains(&document)
    {
        out.warnings.push(PlanWarning {
            kind: PlanWarningKind::CutoffDrift,
            legs: Vec::new(),
            entries: Vec::new(),
            message: format!(
                "the document date {} is outside {} ({} through {}), where the effective date {} posts: check the cutoff",
                document.render(),
                period.code,
                period.start.render(),
                period
                    .end
                    .add_days(-1)
                    .map_or_else(|_| period.end.render(), DateDay::render),
                proposal.effective_date.render(),
            ),
        });
    }
    out.warnings.sort_by_key(|w| w.kind);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BookKeys, Entropy};
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_intents::PostIntent;
    use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, RevocationRequest, UnitPolicy};
    use fa_model::{AccountType, Id128, Oid, account_vid};
    use fa_money::UnitRegistry;
    use fa_time::{FiscalCalendar, PeriodTransition};
    use fgdb::MemVfs;
    use std::path::Path;

    const PRINCIPAL: VId = VId(1);

    fn cap(ops: &[&str]) -> Capability {
        Capability::embedded(PRINCIPAL, ops).unwrap()
    }

    #[test]
    fn day_distance_handles_extreme_i32_dates_without_overflow() {
        assert_eq!(day_distance(DateDay(i32::MIN), DateDay(i32::MAX)), u32::MAX);
        assert_eq!(day_distance(DateDay(i32::MAX), DateDay(i32::MIN)), u32::MAX);
        assert_eq!(
            day_distance(DateDay(i32::MIN), DateDay(0)),
            i32::MIN.unsigned_abs()
        );
        assert_eq!(day_distance(DateDay(10), DateDay(15)), 5);
        assert_eq!(day_distance(DateDay(15), DateDay(10)), 5);
    }

    #[test]
    fn duplicate_scan_requires_current_nonrevoked_whole_book_read_authority() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let book_id = Id128([119; 16]);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("plan-warnings-book"),
                BookKeys::for_development(119),
                BookSpec {
                    book_id,
                    name: "Plan warnings authority".into(),
                    base_unit: usd,
                    calendar: FiscalCalendar::monthly("plan-warnings", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(119),
            ))
            .unwrap();
        let day = DateDay::from_ymd(2026, 1, 10).unwrap();
        let accounts: Vec<_> = [("1000", AccountType::ASSET), ("4000", AccountType::REVENUE)]
            .into_iter()
            .map(|(code, kind)| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: kind.0,
                normal_balance: u8::from(kind == AccountType::REVENUE),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                PRINCIPAL,
                day,
                b"pw-chart",
                &cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(&cx, 2026, PRINCIPAL, &cap(&["schema_change"])))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.transition_period(
                &cx,
                "FY2026-P01",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"pw-open",
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap();
        let doc = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"invoice evidence".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &doc))
            .unwrap()
            .unwrap();
        let make_proposal = |key: &[u8]| {
            let amount = Amount::new(usd, 12_345);
            let legs = vec![
                LegPayload::simple(Side::Debit, account_vid(book_id, "1000"), amount),
                LegPayload::simple(Side::Credit, account_vid(book_id, "4000"), amount),
            ];
            EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: book.seal_text(&cx, "duplicate candidate").unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([54; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![doc.evidence_ref(1)],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
        };
        let first_proposal = make_proposal(b"pw-first");
        let second_proposal = make_proposal(b"pw-second");
        let batch = [&b"pw-first"[..], b"pw-second", b"pw-third"].map(&make_proposal);
        let posted = runtime
            .block_on(book.post(
                &cx,
                PostRequest {
                    proposal: first_proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: cap(&["post"]),
                },
            ))
            .unwrap()
            .unwrap();
        let intent = PostIntent::new(second_proposal, Vec::new()).unwrap();
        let plan = runtime
            .block_on(book.plan_with_history(&cx, intent, &cap(&["post"])))
            .unwrap()
            .unwrap();
        let head = book.head(&cx).unwrap();
        let reader = cap(&["read"]);

        // Positive control: current whole-book read detects the duplicate entry.
        let warned = book.plan_warnings(&cx, &plan, &reader).unwrap();
        assert!(
            warned.warnings.iter().any(|w| {
                w.kind == PlanWarningKind::PossibleDuplicate
                    && w.entries == [posted.entry_ref().vid]
            }),
            "current whole-book read detects duplicate entry: {warned:?}"
        );
        assert!(warned.unchecked.is_empty());

        // A batch: the recorded member only finds itself, and a later member
        // sees the earlier ones as well (fa-r8zg.38).
        let vid = posted.entry_ref().vid;
        let members = batch.each_ref();
        let similar = |members: &[&EntryPayload], staged: &[(VId, &EntryPayload)]| {
            book.similar_members(&cx, members, &reader, staged)
                .unwrap()
                .expect("the whole book is readable")
        };
        let found = |similar: Vec<SimilarMember>| -> Vec<(usize, Option<VId>, Option<usize>)> {
            assert!(
                similar
                    .iter()
                    .all(|found| found.can_give_a_reason && !found.needs_reason)
            );
            similar
                .iter()
                .map(|found| (found.member, found.nearest, found.earlier))
                .collect()
        };
        assert_eq!(
            found(similar(&members, &[])),
            [(1, Some(vid), None), (2, Some(vid), Some(1))]
        );
        // What the draft already holds is a repeated command, and a twin.
        let second = proposal_vid(&batch[1]).unwrap();
        let beside = similar(&members, &[(second, &batch[1])]);
        assert!(
            beside[0]
                .message
                .starts_with("2 recorded or staged entries")
        );
        assert_eq!(beside.len(), 1);
        assert_eq!((beside[0].member, beside[0].earlier), (2, None));
        // A staged entry that is recorded by now counts once.
        let beside = similar(&members[1..2], &[(vid, &batch[0])]);
        assert!(beside[0].message.starts_with("1 recorded or staged entry"));

        // What is reversed beside it is no twin, wherever the reversal stands:
        // in the batch, or staged in the draft that a single entry goes to.
        let reversing = |target: VId| {
            let mut undo = batch[0].clone();
            undo.idempotency_key = format!("pw-undo-{target:?}").into_bytes();
            undo.class = EntryClass::REVERSAL;
            undo.supersession = vec![fa_model::Supersession {
                target: fa_model::EntryRef {
                    vid: target,
                    ..posted.entry_ref()
                },
                kind: SupersessionKind::Reverses,
                reason_code: 1,
            }];
            undo
        };
        let undo = reversing(vid);
        assert_eq!(
            found(similar(&[&undo, &batch[1], &batch[2]], &[])),
            [(2, None, Some(1))]
        );
        assert!(similar(&members[1..2], &[(reversal_vid(vid), &undo)]).is_empty());
        // That reversal reversed again restores the entry, whichever comes
        // first in the list.
        let redo = reversing(reversal_vid(vid));
        for members in [[&undo, &redo, &batch[1]], [&redo, &undo, &batch[1]]] {
            assert_eq!(found(similar(&members, &[])), [(2, Some(vid), None)]);
        }
        // A member that the batch itself reverses is neither judged nor found.
        let undo_second = reversing(second);
        assert_eq!(
            found(similar(&[&batch[1], &undo_second, &batch[2]], &[])),
            [(2, Some(vid), None)]
        );

        // Two batches of an external feed are told apart, and have no room for
        // a reason; an ordinary entry beside them that names the party has,
        // and needs one. What a posting rule derives has no room either.
        let for_party = |key: &[u8]| {
            let mut entry = batch[0].clone();
            entry.idempotency_key = key.to_vec();
            for leg in &mut entry.legs {
                leg.dimension_set = vec![(fa_model::PARTY_DIMENSION, VId(7))];
            }
            entry
        };
        let feed = |key: &[u8]| {
            let mut entry = for_party(key);
            entry.extensions = vec![(EXTERNAL_SUBLEDGER_EXTENSION, vec![1])];
            entry
        };
        let (monday, tuesday) = (feed(b"pw-monday"), feed(b"pw-tuesday"));
        let by_hand = for_party(b"pw-by-hand");
        let mut by_rule = for_party(b"pw-by-rule");
        by_rule.origin = EntryOrigin::Rule {
            rule_version_oid: Oid([55; 32]),
            event_ref: VId(8),
            inputs_digest: [56; 32],
        };
        let reasons: Vec<_> = similar(&[&monday, &by_hand, &tuesday, &by_rule], &[])
            .iter()
            .map(|found| (found.member, found.can_give_a_reason, found.needs_reason))
            .collect();
        assert_eq!(
            reasons,
            [(1, true, true), (2, false, false), (3, false, false)]
        );
        assert!(NumberSaid::FeedBatch.tells_apart(NumberSaid::FeedBatch));

        // Expired capability must NOT read other entries to emit PossibleDuplicate.
        let expired = reader.clone().expiring_at(head);
        // The caller is told that nothing was compared, not that nothing is alike.
        assert_eq!(
            book.similar_members(&cx, &members, &expired, &[]).unwrap(),
            None
        );
        let warned_expired = book.plan_warnings(&cx, &plan, &expired).unwrap();
        assert!(
            !warned_expired
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::PossibleDuplicate),
            "expired reader must not disclose sibling entries"
        );
        assert!(
            warned_expired
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::PossibleDuplicate)
        );

        // Revoked capability must NOT read other entries to emit PossibleDuplicate.
        let context = book.context().clone();
        let revoke = RevocationRequest {
            capability: cap(&["issue_capability"]),
            revoked: reader.commitment().unwrap(),
            effective_date: day,
            idempotency_key: b"pw-revoke-reader".to_vec(),
            description: book.seal_text(&cx, "revoke plan warnings reader").unwrap(),
        };
        runtime
            .block_on(fa_journal::revoke_capability(
                &mut book.db,
                &cx,
                &context,
                revoke,
            ))
            .unwrap()
            .unwrap();
        let warned_revoked = book.plan_warnings(&cx, &plan, &reader).unwrap();
        assert!(
            !warned_revoked
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::PossibleDuplicate),
            "revoked reader must not disclose sibling entries"
        );
        assert!(
            warned_revoked
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::PossibleDuplicate)
        );
        assert!(
            warned_revoked
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::UnusualAccount)
        );
        // Every decision card must replay bit-for-bit under its enforced policy epoch.
        assert_eq!(warned.decision_cards.len(), 3);
        for dc in &warned.decision_cards {
            assert_eq!(dc.card.fallback.action, "registry_default");
            assert_eq!(dc.card.chosen.action, "registry_default");
            dc.card.verify_replay(dc.policy_epoch).unwrap();
        }
    }

    #[test]
    fn unusual_account_warns_only_for_rare_preparer_on_established_account_and_skips_reversals() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let book_id = Id128([120; 16]);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("plan-warnings-unusual-book"),
                BookKeys::for_development(120),
                BookSpec {
                    book_id,
                    name: "Unusual account warnings".into(),
                    base_unit: usd,
                    calendar: FiscalCalendar::monthly("pw-unusual", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(120),
            ))
            .unwrap();
        let day = DateDay::from_ymd(2026, 1, 10).unwrap();
        let accounts: Vec<_> = [("1000", AccountType::ASSET), ("5000", AccountType::EXPENSE)]
            .into_iter()
            .map(|(code, kind)| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: kind.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                PRINCIPAL,
                day,
                b"ua-chart",
                &cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(&cx, 2026, PRINCIPAL, &cap(&["schema_change"])))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.transition_period(
                &cx,
                "FY2026-P01",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"ua-open",
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap();
        let doc = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"expense voucher".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &doc))
            .unwrap()
            .unwrap();

        let alice = VId(10);
        let bob = VId(20);
        let desc = book.seal_text(&cx, "expense").unwrap();
        let mk_entry = |who: VId, key: &[u8], cents: i128| {
            let amount = Amount::new(usd, cents);
            let legs = vec![
                LegPayload::simple(Side::Debit, account_vid(book_id, "5000"), amount),
                LegPayload::simple(Side::Credit, account_vid(book_id, "1000"), amount),
            ];
            EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: desc.clone(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([55; 32]),
                    intent_kind: 1,
                },
                principal_ref: who,
                session_ref: None,
                evidence: vec![doc.evidence_ref(1)],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
        };

        // Alice posts 2 live entries to 5000/1000 (establishing account history).
        let alice_cap = Capability::embedded(alice, &["post", "read"]).unwrap();
        for (key, cents) in [(b"a1".as_slice(), 11_111), (b"a2".as_slice(), 22_222)] {
            runtime
                .block_on(book.post(
                    &cx,
                    PostRequest {
                        proposal: mk_entry(alice, key, cents),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: alice_cap.clone(),
                    },
                ))
                .unwrap()
                .unwrap();
        }

        // Alice planning a 3rd entry: single preparer -> NO UnusualAccount warning.
        let alice_plan = runtime
            .block_on(book.plan_with_history(
                &cx,
                PostIntent::new(mk_entry(alice, b"a3", 33_333), Vec::new()).unwrap(),
                &alice_cap,
            ))
            .unwrap()
            .unwrap();
        let alice_warn = book.plan_warnings(&cx, &alice_plan, &alice_cap).unwrap();
        assert!(
            !alice_warn
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::UnusualAccount),
            "established preparer must not get UnusualAccount: {alice_warn:?}"
        );

        // Bob (never posted to 5000/1000) plans an entry -> UnusualAccount warning fires!
        let bob_cap = Capability::embedded(bob, &["post", "read"]).unwrap();
        let bob_plan = runtime
            .block_on(book.plan_with_history(
                &cx,
                PostIntent::new(mk_entry(bob, b"b1", 44_444), Vec::new()).unwrap(),
                &bob_cap,
            ))
            .unwrap()
            .unwrap();
        let bob_warn = book.plan_warnings(&cx, &bob_plan, &bob_cap).unwrap();
        let ua = bob_warn
            .warnings
            .iter()
            .find(|w| w.kind == PlanWarningKind::UnusualAccount)
            .expect("first-time preparer on established account must emit UnusualAccount");
        assert_eq!(ua.legs, vec![0, 1]);
        assert!(ua.message.contains("jet.unusual_preparers"));

        // PossibleDuplicate refusal cites FA-REF-213 and exit 3.
        let dup_prop = mk_entry(bob, b"b-dup", 11_111);
        let similar = book
            .similar_members(&cx, &[&dup_prop], &bob_cap, &[])
            .unwrap()
            .expect("the whole book is readable");
        assert_eq!(
            similar.len(),
            1,
            "same legs/amount within window must trigger PossibleDuplicate"
        );
        let refusal = possible_duplicate_refusal(&similar[0]);
        assert_eq!(refusal.code, code::POSSIBLE_DUPLICATE);
        assert_eq!(refusal.exit, exit::REFUSAL);
        assert!(refusal.fix.contains("--allow-duplicate"));
    }
}
