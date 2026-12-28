#![forbid(unsafe_code)]
//! Palimpsest — supersession lineage (`Reverse`, `Replace`, `Reclass`,
//! `Restate`), netting laws (`FA-INV-08.net-law`), paired replacement
//! (`FA-INV-08.replacement-paired`), restatement case lifecycle (`plan §8.4`),
//! migration run state/modes, and counterfactual scratch-book commit-sequence
//! translation (plan §8, §15.2; beads `fa-jgqi`, `fa-oz3`).

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{
    Disposition, EncodeError, Entry, EntryClass, EntryPayload, EntryRef, Id128, LegPayload, Oid,
    Pending, SupersessionKind, Writer, domain_digest,
};
use fa_money::{Side, UnitId};
use fa_registry::EntryClasses;
use fa_registry::g0::SupersessionKinds;
use fa_time::DateDay;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

mod reclassification;

pub use reclassification::Error as ReclassificationError;

/// `H(domain ‖ canonical SeqMap)`.
pub const SEQ_MAP_DOMAIN: &[u8] = b"fa:seq-map:v1";
pub const SEQ_MAP_VERSION: u16 = 1;
/// The scope a scratch book replays: accounting objects only (§15.2).
pub const SCOPE_ACCOUNTING_OBJECTS_ONLY: u8 = 1;

/// One replayed source commit and the scratch commit that reproduces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqPair {
    pub source_seq: CommitSeq,
    /// The source commit's marker object id (its place in the source chain).
    pub source_marker: [u8; 32],
    pub scratch_seq: CommitSeq,
}

/// Encode canonical `SeqMap` bytes.
pub fn encode_seq_map(
    source_book: Id128,
    source_prefix: CommitSeq,
    pairs: &[SeqPair],
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.u16(SEQ_MAP_VERSION)
        .fixed(&source_book.0)
        .u64(source_prefix.0)
        .u8(SCOPE_ACCOUNTING_OBJECTS_ONLY)
        .list(pairs, |w, p| {
            w.u64(p.source_seq.0)
                .fixed(&p.source_marker)
                .u64(p.scratch_seq.0);
        });
    w.finish()
}

/// Compute the domain-separated `SeqMap` digest.
pub fn seq_map_digest(
    source_book: Id128,
    source_prefix: CommitSeq,
    pairs: &[SeqPair],
) -> Result<[u8; 32], EncodeError> {
    Ok(domain_digest(
        SEQ_MAP_DOMAIN,
        &[&encode_seq_map(source_book, source_prefix, pairs)?],
    ))
}

/// Check that a sequence of `SeqPair`s is strictly increasing on both sides.
#[must_use]
pub fn seq_pairs_are_monotone(pairs: &[SeqPair]) -> bool {
    pairs
        .windows(2)
        .all(|w| w[0].source_seq < w[1].source_seq && w[0].scratch_seq < w[1].scratch_seq)
}

/// Translate `source_known_at` through `pairs` within `[0, source_prefix]`.
#[must_use]
pub fn translate_seq(
    source_prefix: CommitSeq,
    pairs: &[SeqPair],
    source_known_at: CommitSeq,
) -> Option<CommitSeq> {
    if source_known_at > source_prefix {
        return None;
    }
    pairs
        .iter()
        .take_while(|p| p.source_seq <= source_known_at)
        .last()
        .map(|p| p.scratch_seq)
}

/// The migration run's declared mode (plan §8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    OpeningOnly,
    PeriodBalances,
    FullDetail,
}

impl RunMode {
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::OpeningOnly => 0,
            Self::PeriodBalances => 1,
            Self::FullDetail => 2,
        }
    }
}

/// The `state` projection of a migration run vertex (lifecycle-by-transition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Open,
    Finalized,
    Abandoned,
}

impl RunState {
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Finalized => 1,
            Self::Abandoned => 2,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Finalized => "Finalized",
            Self::Abandoned => "Abandoned",
        }
    }

    #[must_use]
    pub fn from_scalar(v: Option<&CanonicalScalar>) -> Option<Self> {
        match v {
            Some(CanonicalScalar::Int(0)) => Some(Self::Open),
            Some(CanonicalScalar::Int(1)) => Some(Self::Finalized),
            Some(CanonicalScalar::Int(2)) => Some(Self::Abandoned),
            _ => None,
        }
    }

    #[must_use]
    pub fn scalar(self) -> CanonicalScalar {
        CanonicalScalar::Int(i64::from(self.tag()))
    }
}

/// One declared line of the legacy trial balance: the account's net in
/// debit sign (`debits − credits`), never zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialBalanceLine {
    pub account_code: String,
    pub unit: UnitId,
    pub mantissa: i128,
}

/// One elapsed period of a `PeriodBalances` run (plan §8.6): the legacy
/// trial balance as of the period's end — cumulative from the run's opening
/// date — and the document that states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodBalance {
    pub period_code: String,
    pub trial_balance: Oid,
    /// Strictly ascending by `(account_code, unit)`, never zero.
    pub lines: Vec<TrialBalanceLine>,
}

/// One node in the journal's `SUPERSEDES` lineage graph (plan §8.1–§8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupersessionNode {
    pub vid: VId,
    pub class: EntryClass,
    pub supersedes: Option<VId>,
}

/// Validate that `target` has an unreversed ancestry chain in `nodes` before
/// admitting a new `Reversal` (plan §8.1, bead `fa-wck`):
/// returns `Err(ancestor_vid)` if `target` or any `SUPERSEDES` ancestor has
/// already been reversed by a committed `Reversal` entry.
pub fn validate_unreversed_ancestry(
    nodes: &BTreeMap<VId, SupersessionNode>,
    reversed_targets: &BTreeSet<VId>,
    target: VId,
) -> Result<(), VId> {
    let mut cursor = Some(target);
    let mut visited = BTreeSet::new();
    while let Some(v) = cursor {
        if !visited.insert(v) {
            break;
        }
        if reversed_targets.contains(&v) {
            return Err(v);
        }
        cursor = nodes.get(&v).and_then(|n| n.supersedes);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Netting laws and supersession validation (FA-INV-08.net-law, FA-INV-08.replacement-paired)
// ---------------------------------------------------------------------------

/// Registered netting law for a `SupersessionKind` (`registries/supersession_kinds.toml`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NettingLaw {
    /// Exact side-swap negation (`Reverses`): target + reversal nets to zero.
    Negation,
    /// Paired `(Reversal, Replacement)` in one batch (`Replaces`): reversal zeroes
    /// the target and replacement supplies the corrected legs.
    PairedReplacement,
    /// Partial reclassification (`Reclassifies`): moves a subset of leg amounts
    /// to new accounts or dimensions without negating the entire target.
    PartialReclassification,
    /// Delta addition (`Revises`, `Restates`): target plus delta legs.
    Delta,
    /// Two-phase resolution (`Resolves`): releases pending hold and posts resolved
    /// sub-vector if `Disposition::Posts`.
    TwoPhaseResolution,
}

impl NettingLaw {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Negation => "negation",
            Self::PairedReplacement => "paired_replacement",
            Self::PartialReclassification => "partial_reclassification",
            Self::Delta => "delta",
            Self::TwoPhaseResolution => "two_phase_resolution",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "negation" => Some(Self::Negation),
            "paired_replacement" => Some(Self::PairedReplacement),
            "partial_reclassification" => Some(Self::PartialReclassification),
            "delta" => Some(Self::Delta),
            "two_phase_resolution" => Some(Self::TwoPhaseResolution),
            _ => None,
        }
    }
}

/// Total mapping from `SupersessionKind` to its registered `NettingLaw` (`FA-INV-08.net-law`).
#[must_use]
pub fn netting_law_for(kind: SupersessionKind) -> NettingLaw {
    match kind {
        SupersessionKind::Reverses => NettingLaw::Negation,
        SupersessionKind::Replaces => NettingLaw::PairedReplacement,
        SupersessionKind::Reclassifies => NettingLaw::PartialReclassification,
        SupersessionKind::Revises | SupersessionKind::Restates => NettingLaw::Delta,
        SupersessionKind::Resolves => NettingLaw::TwoPhaseResolution,
    }
}

/// Errors returned by Palimpsest supersession / lineage / restatement validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PalimpsestError {
    /// Target class is not reversible under `supersession_kinds.toml`.
    TargetClassNotReversible {
        class: String,
        why: String,
        corrective_route: String,
    },
    /// Paired replacement failed validation (`FA-INV-08.replacement-paired`).
    InvalidReplacementPair(String),
    /// Partial reclassification failed validation.
    InvalidReclassification(String),
    /// The reclassification's legs do not move the target's amounts: which
    /// account and unit, and by how much.
    ReclassificationMove(ReclassificationError),
    /// Lineage cycle detected (`FA-INV-08.dag`).
    LineageCycle { vid: VId },
    /// Unpaired replacement detected in a lineage component (`FA-INV-08.replacement-paired`).
    UnpairedReplacement {
        replacement_vid: VId,
        target_vid: VId,
    },
    /// Overflow while computing net positions.
    Overflow,
}

impl std::fmt::Display for PalimpsestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TargetClassNotReversible {
                class,
                why,
                corrective_route,
            } => write!(
                f,
                "class `{class}` is not reversible: {why} ({corrective_route})"
            ),
            Self::InvalidReplacementPair(m) => write!(f, "invalid replacement pair: {m}"),
            Self::InvalidReclassification(m) => write!(f, "invalid reclassification: {m}"),
            Self::ReclassificationMove(e) => write!(f, "invalid reclassification: {e}"),
            Self::LineageCycle { vid } => {
                write!(f, "supersession lineage cycle at {:032x}", vid.0)
            }
            Self::UnpairedReplacement {
                replacement_vid,
                target_vid,
            } => write!(
                f,
                "unpaired Replacement {:032x} targeting {:032x} without a paired Reversal",
                replacement_vid.0, target_vid.0
            ),
            Self::Overflow => write!(f, "arithmetic overflow in lineage fold"),
        }
    }
}

impl std::error::Error for PalimpsestError {}

/// Check whether `target` is reversible under `supersession_kinds.toml`.
///
/// The kernel's Reverses admission and lineage validation both judge here,
/// so the table has one reading (fa-s3wz). The admission's one exception is
/// the exact Reversal of a PeriodEndItemRevaluation, which fa-journal judges
/// against the items it valued instead (fa-pen1); replacing or reclassifying
/// that Revaluation still reads the table here.
///
/// A `finalized_run` target (an imported entry) passes here: whether its run
/// makes it count is no property of the entry, so fa-journal reads the run
/// at admission (fa-ir9f).
pub fn check_target_reversible(target: &EntryPayload) -> Result<(), PalimpsestError> {
    static TABLE: std::sync::OnceLock<Result<SupersessionKinds, String>> =
        std::sync::OnceLock::new();
    let sup = TABLE
        .get_or_init(|| {
            let classes = EntryClasses::embedded().map_err(|e| e.to_string())?;
            SupersessionKinds::embedded(&classes).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| PalimpsestError::InvalidReplacementPair(e.clone()))?;
    let class_name = target.class.name().unwrap_or("?");
    let Some(row) = sup.target_class(class_name) else {
        return Err(PalimpsestError::TargetClassNotReversible {
            class: class_name.to_string(),
            why: "unregistered class".into(),
            corrective_route: "use a registered posting class".into(),
        });
    };
    match row.reversible.as_str() {
        "yes" | "finalized_run" => Ok(()),
        "posts_only" => {
            if matches!(
                target.pending,
                Some(Pending {
                    disposition: Some(Disposition::Posts { .. }),
                    ..
                })
            ) {
                Ok(())
            } else {
                Err(PalimpsestError::TargetClassNotReversible {
                    class: class_name.to_string(),
                    why: row.why.clone(),
                    corrective_route: row.corrective_route.clone(),
                })
            }
        }
        _ => Err(PalimpsestError::TargetClassNotReversible {
            class: class_name.to_string(),
            why: row.why.clone(),
            corrective_route: row.corrective_route.clone(),
        }),
    }
}

/// Check that `reversal_legs` is the exact side-swap of `target_legs`
/// (native amounts, dimensions, and functional `base_amount` all match:
/// a Reversal never reprices, plan §4.4, §8.2).
#[must_use]
pub fn is_exact_side_swap(target_legs: &[LegPayload], reversal_legs: &[LegPayload]) -> bool {
    !target_legs.is_empty()
        && target_legs.len() == reversal_legs.len()
        && target_legs.iter().zip(reversal_legs).all(|(o, r)| {
            o.account_ref == r.account_ref
                && o.amount == r.amount
                && o.base_amount == r.base_amount
                && o.dimension_set == r.dimension_set
                && matches!(
                    (o.side, r.side),
                    (Side::Debit, Side::Credit) | (Side::Credit, Side::Debit)
                )
        })
}

/// Validate a paired `(Reversal, Replacement)` batch (`FA-INV-08.replacement-paired`, plan §8.2).
///
/// Both entries must target `target_ref` (`Reversal` via `SupersessionKind::Reverses`,
/// `Replacement` via `SupersessionKind::Replaces`), `reversal` must be the exact
/// side-swap of `target`, and `replacement` must be valid and balanced and
/// change the date, the period, a leg or a settled item of `target`.
pub fn validate_replacement_pair(
    target: &EntryPayload,
    target_ref: EntryRef,
    reversal: &EntryPayload,
    replacement: &EntryPayload,
) -> Result<(), PalimpsestError> {
    check_target_reversible(target)?;

    if reversal.class != EntryClass::REVERSAL {
        return Err(PalimpsestError::InvalidReplacementPair(format!(
            "first entry of replacement pair must be Reversal, found {:?}",
            reversal.class.name()
        )));
    }
    if replacement.class != EntryClass::REPLACEMENT {
        return Err(PalimpsestError::InvalidReplacementPair(format!(
            "second entry of replacement pair must be Replacement, found {:?}",
            replacement.class.name()
        )));
    }
    reversal
        .validate()
        .map_err(|e| PalimpsestError::InvalidReplacementPair(format!("reversal: {e}")))?;
    replacement
        .validate()
        .map_err(|e| PalimpsestError::InvalidReplacementPair(format!("replacement: {e}")))?;

    let [rev_sup] = reversal.supersession.as_slice() else {
        return Err(PalimpsestError::InvalidReplacementPair(
            "reversal must carry exactly one supersession".into(),
        ));
    };
    if rev_sup.kind != SupersessionKind::Reverses || rev_sup.target != target_ref {
        return Err(PalimpsestError::InvalidReplacementPair(
            "reversal supersession must be Reverses targeting the replaced entry".into(),
        ));
    }

    let [rep_sup] = replacement.supersession.as_slice() else {
        return Err(PalimpsestError::InvalidReplacementPair(
            "replacement must carry exactly one supersession".into(),
        ));
    };
    if rep_sup.kind != SupersessionKind::Replaces || rep_sup.target != target_ref {
        return Err(PalimpsestError::InvalidReplacementPair(
            "replacement supersession must be Replaces targeting the same entry as the paired reversal".into(),
        ));
    }

    if !is_exact_side_swap(&target.legs, &reversal.legs) {
        return Err(PalimpsestError::InvalidReplacementPair(
            "paired reversal legs are not the exact side-swap of the target entry".into(),
        ));
    }

    // A replacement that keeps the native legs but values them at a corrected
    // rate (new base amounts from new Rate evidence) does replace something:
    // a Reversal never reprices (plan §4.4, §8.2), so this is the route the
    // kernel and the CLI name for an FX correction. The same legs on another
    // day, in another period, or settling another item are a correction too:
    // `WrongPeriod` is a registered reason.
    let same_as_target = target.effective_date == replacement.effective_date
        && target.effective_period == replacement.effective_period
        && target.legs.len() == replacement.legs.len()
        && target.legs.iter().zip(&replacement.legs).all(|(a, b)| {
            a.side == b.side
                && a.account_ref == b.account_ref
                && a.amount == b.amount
                && a.base_amount == b.base_amount
                && a.dimension_set == b.dimension_set
                && a.settles == b.settles
        });
    if same_as_target {
        return Err(PalimpsestError::InvalidReplacementPair(
            "the replacement repeats the date, the period, the legs and the settled items of the entry it corrects; nothing is replaced".into(),
        ));
    }

    Ok(())
}

type DimSet = Vec<(u32, VId)>;

/// Validate a partial `Reclassification` entry against `target` (plan §8.2,
/// `SupersessionKind::Reclassifies`).
///
/// A reclassification moves a positive subset of one or more legs of `target`
/// to new accounts or dimensions in the same unit without negating the entire
/// entry. Each unit and original target side must deliver exactly what it
/// releases; an unrelated balanced pair is not part of that move.
pub fn validate_reclassification(
    target: &EntryPayload,
    target_ref: EntryRef,
    reclass: &EntryPayload,
) -> Result<(), PalimpsestError> {
    check_target_reversible(target)?;
    if reclass.class != EntryClass::RECLASSIFICATION {
        return Err(PalimpsestError::InvalidReclassification(format!(
            "expected class Reclassification, found {:?}",
            reclass.class.name()
        )));
    }
    reclass
        .validate()
        .map_err(|e| PalimpsestError::InvalidReclassification(e.to_string()))?;

    let [sup] = reclass.supersession.as_slice() else {
        return Err(PalimpsestError::InvalidReclassification(
            "reclassification must carry exactly one Reclassifies supersession".into(),
        ));
    };
    if sup.kind != SupersessionKind::Reclassifies || sup.target != target_ref {
        return Err(PalimpsestError::InvalidReclassification(
            "reclassification must cite target with SupersessionKind::Reclassifies".into(),
        ));
    }

    fn movement(leg: &LegPayload) -> reclassification::Leg<'_, [(u32, VId)]> {
        reclassification::Leg {
            account: leg.account_ref.0,
            unit: leg.amount.unit.0,
            debit: leg.side == Side::Debit,
            dimensions: &leg.dimension_set,
            amount: leg.amount.mantissa,
        }
    }
    reclassification::validate(
        target.legs.iter().map(movement),
        reclass.legs.iter().map(movement),
    )
    .map_err(|error| match error {
        reclassification::Error::Overflow => PalimpsestError::Overflow,
        other => PalimpsestError::ReclassificationMove(other),
    })
}

/// `target` as the live reclassifications in `prior` left it (plan §8.2,
/// `Reclassifies`: the net effect is the target plus every reclassification
/// delta). Each of a prior reclassification's legs that reduces one of the
/// target's buckets (account, unit, side, dimensions) is taken out of that
/// bucket's legs in order; a leg reduced to nothing stays at zero, so a
/// further move out of it is judged as exceeding it. Judging a new
/// reclassification against the result bounds every move by what the
/// earlier ones left.
pub fn remaining_after_reclassifications(
    target: &EntryPayload,
    prior: &[&EntryPayload],
) -> Result<EntryPayload, PalimpsestError> {
    let side_tag = |s: Side| match s {
        Side::Debit => 0u8,
        Side::Credit => 1u8,
    };
    let key_of = |leg: &LegPayload, side: Side| {
        (
            leg.account_ref,
            leg.amount.unit,
            side_tag(side),
            leg.dimension_set.clone(),
        )
    };
    let buckets: std::collections::BTreeSet<(VId, UnitId, u8, DimSet)> = target
        .legs
        .iter()
        .map(|leg| key_of(leg, leg.side))
        .collect();
    let mut reduced: BTreeMap<(VId, UnitId, u8, DimSet), i128> = BTreeMap::new();
    for reclass in prior {
        for leg in &reclass.legs {
            let opposite = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
            let key = key_of(leg, opposite);
            if buckets.contains(&key) {
                let slot = reduced.entry(key).or_insert(0);
                *slot = slot
                    .checked_add(leg.amount.mantissa)
                    .ok_or(PalimpsestError::Overflow)?;
            }
        }
    }
    let mut remaining = target.clone();
    remaining.legs.clear();
    for leg in &target.legs {
        let key = key_of(leg, leg.side);
        let owed = reduced.get_mut(&key);
        let take = owed.as_ref().map_or(0, |o| (**o).min(leg.amount.mantissa));
        if let Some(o) = owed {
            *o = o.checked_sub(take).ok_or(PalimpsestError::Overflow)?;
        }
        let left = leg
            .amount
            .mantissa
            .checked_sub(take)
            .ok_or(PalimpsestError::Overflow)?;
        let mut kept = leg.clone();
        kept.amount.mantissa = left;
        remaining.legs.push(kept);
    }
    if reduced.values().any(|left| *left != 0) {
        return Err(PalimpsestError::InvalidReclassification(
            "earlier reclassifications move more out of the target than it posted".into(),
        ));
    }
    Ok(remaining)
}

// ---------------------------------------------------------------------------
// Lineage chain, netting computation, and `fa explain lineage` (plan §8.1–§8.3)
// ---------------------------------------------------------------------------

/// One supersession link in a `LineageReport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageEdgeSummary {
    pub kind: SupersessionKind,
    pub netting_law: NettingLaw,
    pub target_vid: VId,
    pub reason_code: u16,
}

/// Summary of one entry in a `LineageReport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageEntrySummary {
    pub vid: VId,
    pub entry_digest: [u8; 32],
    pub class: EntryClass,
    pub effective_date: DateDay,
    pub effective_period: Option<String>,
    pub recorded_at: CommitSeq,
    pub live: bool,
    /// This entry reverses an entry that is itself a Reversal: it revives
    /// what that reversal negated, by parity (plan §8.2, flagged here).
    pub reverses_reversal: bool,
    pub supersedes: Vec<LineageEdgeSummary>,
}

/// Net native-unit position per `(account_ref, unit, dimension_set)` across a lineage chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetPosition {
    pub account_ref: VId,
    pub unit: UnitId,
    pub dimension_set: DimSet,
    pub debits: i128,
    pub credits: i128,
    /// `debits - credits` (positive = net debit, negative = net credit, 0 = flat).
    pub net_debit: i128,
}

/// Complete lineage explanation for an entry (`fa explain lineage <entry-vid>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageReport {
    pub queried_vid: VId,
    pub root_vid: VId,
    pub known_at: Option<CommitSeq>,
    pub entries: Vec<LineageEntrySummary>,
    pub net_positions: Vec<NetPosition>,
    /// The root is reversed, no replacement stands, and every posted native
    /// and recorded valuation position cancels. Zero native positions alone
    /// do not prove that corrections at different functional values cancel.
    pub fully_reversed: bool,
    pub replaced_by: Option<VId>,
}

/// Compute the connected `SUPERSEDES` lineage component containing `queried_vid`
/// and fold its exact net economic effect under the registered `NettingLaw`s
/// (`FA-INV-08.net-law`, `FA-INV-08.replacement-paired`, `FA-INV-08.dag`).
pub fn explain_lineage(
    all_entries: &[(VId, Entry, CommitSeq)],
    queried_vid: VId,
    known_at: Option<CommitSeq>,
) -> Result<Option<LineageReport>, PalimpsestError> {
    LineageIndex::new(all_entries, known_at).explain(queried_vid)
}

/// Borrowed supersession graph for repeated explanations at one recorded prefix.
/// The caller supplies entries selected for its book, branch and migration
/// visibility; the index additionally applies `known_at` without copying payloads.
pub struct LineageIndex<'a> {
    known_at: Option<CommitSeq>,
    by_vid: BTreeMap<VId, (&'a Entry, CommitSeq)>,
    parents: BTreeMap<VId, Vec<VId>>,
    children: BTreeMap<VId, Vec<VId>>,
    reversed_by: BTreeMap<VId, Vec<VId>>,
    replaced_by: BTreeMap<VId, Vec<VId>>,
}

impl<'a> LineageIndex<'a> {
    #[must_use]
    pub fn new(all_entries: &'a [(VId, Entry, CommitSeq)], known_at: Option<CommitSeq>) -> Self {
        let by_vid: BTreeMap<VId, (&Entry, CommitSeq)> = all_entries
            .iter()
            .filter(|(_, _, seq)| known_at.is_none_or(|k| *seq <= k))
            .map(|(v, e, s)| (*v, (e, *s)))
            .collect();

        // Build each adjacency once for the selected recorded prefix.
        // A target revived by a reversal-of-reversal can later be reversed or replaced
        // again, so `reversed_by` and `replaced_by_map` retain every incoming edge in
        // chronological `(recorded_at, vid)` order rather than overwriting by `VId`.
        let mut parents: BTreeMap<VId, Vec<VId>> = BTreeMap::new();
        let mut children: BTreeMap<VId, Vec<VId>> = BTreeMap::new();
        let mut reversed_by: BTreeMap<VId, Vec<VId>> = BTreeMap::new();
        let mut replaced_by_map: BTreeMap<VId, Vec<VId>> = BTreeMap::new();

        for (vid, (entry, _)) in &by_vid {
            for sup in &entry.proposal.supersession {
                if by_vid.contains_key(&sup.target.vid) {
                    parents.entry(*vid).or_default().push(sup.target.vid);
                    children.entry(sup.target.vid).or_default().push(*vid);
                    if sup.kind == SupersessionKind::Reverses {
                        reversed_by.entry(sup.target.vid).or_default().push(*vid);
                    }
                    if sup.kind == SupersessionKind::Replaces {
                        replaced_by_map
                            .entry(sup.target.vid)
                            .or_default()
                            .push(*vid);
                    }
                }
            }
        }
        let order_key = |v: &VId| (by_vid[v].1, *v);
        for adj in [
            &mut parents,
            &mut children,
            &mut reversed_by,
            &mut replaced_by_map,
        ] {
            for vids in adj.values_mut() {
                vids.sort_by_key(order_key);
            }
        }

        Self {
            known_at,
            by_vid,
            parents,
            children,
            reversed_by,
            replaced_by: replaced_by_map,
        }
    }

    /// Explain one complete connected component, preserving every posted leg
    /// and validating its DAG and replacement pairs independently of other components.
    pub fn explain(&self, queried_vid: VId) -> Result<Option<LineageReport>, PalimpsestError> {
        let by_vid = &self.by_vid;
        if !by_vid.contains_key(&queried_vid) {
            return Ok(None);
        }
        let parents = &self.parents;
        let children = &self.children;
        let reversed_by = &self.reversed_by;
        let replaced_by_map = &self.replaced_by;
        let known_at = self.known_at;
        let order_key = |v: &VId| (by_vid[v].1, *v);

        // Connected component discovery + cycle check.
        let mut component: BTreeSet<VId> = BTreeSet::new();
        let mut stack = vec![queried_vid];
        while let Some(cur) = stack.pop() {
            if !component.insert(cur) {
                continue;
            }
            if let Some(ps) = parents.get(&cur) {
                for &p in ps {
                    stack.push(p);
                }
            }
            if let Some(cs) = children.get(&cur) {
                for &c in cs {
                    stack.push(c);
                }
            }
        }

        let mut visited = BTreeSet::new();
        for &node in &component {
            if visited.contains(&node) {
                continue;
            }
            let mut visiting = BTreeSet::new();
            let mut dfs = vec![(node, false)];
            while let Some((u, exiting)) = dfs.pop() {
                if exiting {
                    visiting.remove(&u);
                    visited.insert(u);
                    continue;
                }
                if visited.contains(&u) {
                    continue;
                }
                if !visiting.insert(u) {
                    return Err(PalimpsestError::LineageCycle { vid: u });
                }
                dfs.push((u, true));
                if let Some(ps) = parents.get(&u) {
                    for &p in ps {
                        if visiting.contains(&p) {
                            return Err(PalimpsestError::LineageCycle { vid: p });
                        }
                        if !visited.contains(&p) {
                            dfs.push((p, false));
                        }
                    }
                }
            }
        }

        // Find the root (earliest ancestor in component with no parents in component).
        let mut root_vid = queried_vid;
        let mut walk_seen = BTreeSet::new();
        while let Some(ps) = parents.get(&root_vid) {
            let Some(&first_parent) = ps.first() else {
                break;
            };
            if !walk_seen.insert(root_vid) {
                return Err(PalimpsestError::LineageCycle { vid: root_vid });
            }
            root_vid = first_parent;
        }

        // Matches the kernel's `entry_stands` law as of `as_of` (or at the full
        // visible horizon when `as_of` is `None`): an entry stands iff no live
        // Reversal committed at or before `as_of` targets it (a reversed reversal
        // revives its target, which may then be reversed again by a later Reversal).
        fn compute_node_live(
            vid: VId,
            as_of: Option<CommitSeq>,
            by_vid: &BTreeMap<VId, (&Entry, CommitSeq)>,
            reversed_by: &BTreeMap<VId, Vec<VId>>,
            memo: &mut BTreeMap<VId, bool>,
            visiting: &mut BTreeSet<VId>,
        ) -> Result<bool, PalimpsestError> {
            if let Some(&cached) = memo.get(&vid) {
                return Ok(cached);
            }
            if !visiting.insert(vid) {
                return Err(PalimpsestError::LineageCycle { vid });
            }
            // Keep deep reversal chains on the heap. A suspended frame resumes
            // at the same child after that child's liveness has been memoized.
            let mut frames = vec![(vid, 0_usize)];
            while let Some((current, next_reversal)) = frames.pop() {
                let Some(&reversal) = reversed_by
                    .get(&current)
                    .and_then(|reversals| reversals.get(next_reversal))
                else {
                    visiting.remove(&current);
                    memo.insert(current, true);
                    continue;
                };
                if as_of.is_some_and(|cutoff| by_vid[&reversal].1 > cutoff) {
                    frames.push((current, next_reversal + 1));
                    continue;
                }
                match memo.get(&reversal) {
                    Some(true) => {
                        visiting.remove(&current);
                        memo.insert(current, false);
                    }
                    Some(false) => frames.push((current, next_reversal + 1)),
                    None => {
                        if !visiting.insert(reversal) {
                            return Err(PalimpsestError::LineageCycle { vid: reversal });
                        }
                        frames.push((current, next_reversal));
                        frames.push((reversal, 0));
                    }
                }
            }
            Ok(memo[&vid])
        }

        // Sort component entries by (recorded_at, vid).
        let mut ordered_vids: Vec<VId> = component.iter().copied().collect();
        ordered_vids.sort_by_key(|v| (by_vid[v].1, *v));

        // Verify FA-INV-08.replacement-paired for every Replacement in the component:
        // each Replacement targeting T at `rep_seq` must pair 1-to-1 with a distinct
        // Reversal targeting T committed at `rev_seq <= rep_seq` that was still live
        // at `rep_seq` (not already neutralized by a reversal-of-reversal, and not
        // already consumed by an earlier Replacement).
        let mut paired_reversals: BTreeSet<VId> = BTreeSet::new();
        for &vid in &ordered_vids {
            let (entry, rep_seq) = by_vid[&vid];
            if entry.proposal.class == EntryClass::REPLACEMENT {
                let [sup] = entry.proposal.supersession.as_slice() else {
                    return Err(PalimpsestError::UnpairedReplacement {
                        replacement_vid: vid,
                        target_vid: root_vid,
                    });
                };
                if sup.kind != SupersessionKind::Replaces {
                    return Err(PalimpsestError::UnpairedReplacement {
                        replacement_vid: vid,
                        target_vid: sup.target.vid,
                    });
                }
                let mut at_rep_memo = BTreeMap::new();
                let mut at_rep_visiting = BTreeSet::new();
                let mut chosen: Option<VId> = None;
                if let Some(revs) = reversed_by.get(&sup.target.vid) {
                    for &rev_vid in revs.iter().rev() {
                        let rev_seq = by_vid[&rev_vid].1;
                        if rev_seq > rep_seq || paired_reversals.contains(&rev_vid) {
                            continue;
                        }
                        if compute_node_live(
                            rev_vid,
                            Some(rep_seq),
                            by_vid,
                            reversed_by,
                            &mut at_rep_memo,
                            &mut at_rep_visiting,
                        )? {
                            chosen = Some(rev_vid);
                            break;
                        }
                    }
                }
                let Some(paired_rev) = chosen else {
                    return Err(PalimpsestError::UnpairedReplacement {
                        replacement_vid: vid,
                        target_vid: sup.target.vid,
                    });
                };
                paired_reversals.insert(paired_rev);
            }
        }

        let mut live_memo: BTreeMap<VId, bool> = BTreeMap::new();
        let mut live_visiting: BTreeSet<VId> = BTreeSet::new();

        let mut summaries = Vec::with_capacity(ordered_vids.len());
        let mut net_map: BTreeMap<(VId, UnitId, DimSet), (i128, i128)> = BTreeMap::new();
        let mut valuation_map: BTreeMap<(VId, UnitId, DimSet), (i128, i128)> = BTreeMap::new();

        for vid in ordered_vids {
            let (entry, recorded_at) = by_vid[&vid];
            let live = compute_node_live(
                vid,
                None,
                by_vid,
                reversed_by,
                &mut live_memo,
                &mut live_visiting,
            )?;
            let supersedes = entry
                .proposal
                .supersession
                .iter()
                .map(|s| LineageEdgeSummary {
                    kind: s.kind,
                    netting_law: netting_law_for(s.kind),
                    target_vid: s.target.vid,
                    reason_code: s.reason_code,
                })
                .collect();
            let reverses_reversal = entry.proposal.supersession.iter().any(|s| {
                s.kind == SupersessionKind::Reverses
                    && by_vid
                        .get(&s.target.vid)
                        .is_some_and(|(target, _)| target.proposal.class == EntryClass::REVERSAL)
            });

            summaries.push(LineageEntrySummary {
                vid,
                entry_digest: entry.entry_digest,
                class: entry.proposal.class,
                effective_date: entry.proposal.effective_date,
                effective_period: entry
                    .proposal
                    .effective_period
                    .as_ref()
                    .map(|p| p.code.clone()),
                recorded_at,
                live,
                reverses_reversal,
                supersedes,
            });

            // Pending holds reserve rather than post; every other monetary entry in
            // the lineage contributes its posted legs (so Original + Reversal cancels
            // to 0 debits-credits net, Replacement supplies the new legs, Reclassification
            // moves the reclassified slice, and Revision/Restatement adds the delta).
            if entry.proposal.class != EntryClass::PENDING {
                for leg in &entry.proposal.legs {
                    // Native positions remain the public output. Also retain
                    // each recorded functional valuation (or its native amount
                    // when untranslated), so FX corrections cannot look fully
                    // reversed merely because their native quantities cancel.
                    for (positions, amount) in [
                        (&mut net_map, leg.amount),
                        (&mut valuation_map, leg.base_amount.unwrap_or(leg.amount)),
                    ] {
                        let key = (leg.account_ref, amount.unit, leg.dimension_set.clone());
                        let slot = positions.entry(key).or_insert((0, 0));
                        match leg.side {
                            Side::Debit => {
                                slot.0 = slot
                                    .0
                                    .checked_add(amount.mantissa)
                                    .ok_or(PalimpsestError::Overflow)?;
                            }
                            Side::Credit => {
                                slot.1 = slot
                                    .1
                                    .checked_add(amount.mantissa)
                                    .ok_or(PalimpsestError::Overflow)?;
                            }
                        }
                    }
                }
            }
        }

        let mut net_positions = Vec::with_capacity(net_map.len());
        for ((account_ref, unit, dimension_set), (debits, credits)) in net_map {
            let net_debit = debits
                .checked_sub(credits)
                .ok_or(PalimpsestError::Overflow)?;
            net_positions.push(NetPosition {
                account_ref,
                unit,
                dimension_set,
                debits,
                credits,
                net_debit,
            });
        }

        let root_live = compute_node_live(
            root_vid,
            None,
            by_vid,
            reversed_by,
            &mut live_memo,
            &mut live_visiting,
        )?;
        // Walk every replacement reachable from `root_vid` (including chains where
        // a Replacement was reversed and replaced again, or where the root was
        // revived and replaced a second time) and report the latest live one.
        let mut live_replacements: Vec<VId> = Vec::new();
        let mut rep_stack: Vec<VId> = Vec::new();
        let mut chain_seen: BTreeSet<VId> = BTreeSet::new();
        chain_seen.insert(root_vid);
        if let Some(reps) = replaced_by_map.get(&root_vid) {
            rep_stack.extend(reps.iter().copied());
        }
        while let Some(rep_vid) = rep_stack.pop() {
            if !chain_seen.insert(rep_vid) {
                continue;
            }
            if compute_node_live(
                rep_vid,
                None,
                by_vid,
                reversed_by,
                &mut live_memo,
                &mut live_visiting,
            )? {
                live_replacements.push(rep_vid);
            }
            if let Some(next_reps) = replaced_by_map.get(&rep_vid) {
                rep_stack.extend(next_reps.iter().copied());
            }
        }
        live_replacements.sort_by_key(order_key);
        let replaced_by = live_replacements.last().copied();
        let fully_reversed = !root_live
            && replaced_by.is_none()
            && !net_positions.is_empty()
            && net_positions.iter().all(|position| position.net_debit == 0)
            && valuation_map
                .values()
                .all(|(debits, credits)| debits == credits);

        Ok(Some(LineageReport {
            queried_vid,
            root_vid,
            known_at,
            entries: summaries,
            net_positions,
            fully_reversed,
            replaced_by,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_model::entry::SCHEMA_MINOR;
    use fa_model::{
        EntryOrigin, Erasable, EvidenceRef, PeriodRef, SealKey, Settlement, Supersession,
    };
    use fa_money::Amount;

    const KEY: SealKey = SealKey([7; 32]);

    fn sample_payload(
        class: EntryClass,
        legs: Vec<LegPayload>,
        supersession: Vec<Supersession>,
    ) -> EntryPayload {
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        EntryPayload {
            schema_minor: SCHEMA_MINOR,
            book_id: Id128([1; 16]),
            branch_id: Id128::TRUNK,
            class,
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            document_date: None,
            description: Erasable::seal(&"sample".to_string(), None, &KEY, [1; 32], [2; 24]),
            effective_period: None,
            legs,
            control: None,
            unit_totals,
            base_totals: None,
            idempotency_key: b"k".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([9; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: vec![EvidenceRef {
                document_oid: Oid([2; 32]),
                doc_commit: [3; 32],
                role: 1,
            }],
            supersession,
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
    }

    #[test]
    fn one_lineage_index_keeps_components_and_recorded_prefixes_independent() {
        let legs = |unit, amount| {
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(unit, amount)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(unit, amount)),
            ]
        };
        let original = sample_payload(EntryClass::ORIGINAL, legs(UnitId(1), 100), Vec::new())
            .seal(Vec::new(), None)
            .unwrap();
        let revision = sample_payload(
            EntryClass::REVISION,
            legs(UnitId(1), 25),
            vec![Supersession {
                target: original.entry_ref(VId(90)),
                kind: SupersessionKind::Revises,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let unrelated = sample_payload(EntryClass::ORIGINAL, legs(UnitId(2), 57), Vec::new())
            .seal(Vec::new(), None)
            .unwrap();
        let entries = vec![
            (VId(10), revision, CommitSeq(3)),
            (VId(80), unrelated, CommitSeq(2)),
            (VId(90), original, CommitSeq(1)),
        ];
        let index = LineageIndex::new(&entries, None);
        let original_report = index.explain(VId(90)).unwrap().unwrap();
        let revision_report = index.explain(VId(10)).unwrap().unwrap();
        assert_eq!(original_report.root_vid, VId(90));
        assert_eq!(revision_report.root_vid, VId(90));
        assert_eq!(original_report.entries, revision_report.entries);
        assert_eq!(original_report.net_positions, revision_report.net_positions);
        assert_eq!(original_report.entries.len(), 2);
        assert_eq!(original_report.net_positions[1].net_debit, 125);
        assert_eq!(revision_report.queried_vid, VId(10));
        assert_eq!(
            explain_lineage(&entries, VId(10), None).unwrap(),
            Some(revision_report)
        );

        let unrelated_report = index.explain(VId(80)).unwrap().unwrap();
        assert_eq!(unrelated_report.root_vid, VId(80));
        assert_eq!(unrelated_report.entries.len(), 1);
        assert_eq!(unrelated_report.net_positions[1].unit, UnitId(2));
        assert_eq!(unrelated_report.net_positions[1].net_debit, 57);
        assert!(index.explain(VId(999)).unwrap().is_none());

        let historical = LineageIndex::new(&entries, Some(CommitSeq(2)));
        let as_posted = historical.explain(VId(90)).unwrap().unwrap();
        assert_eq!(as_posted.known_at, Some(CommitSeq(2)));
        assert_eq!(as_posted.entries.len(), 1);
        assert_eq!(as_posted.net_positions[1].net_debit, 100);
        assert!(historical.explain(VId(10)).unwrap().is_none());
        assert_eq!(
            historical.explain(VId(80)).unwrap().unwrap().net_positions,
            unrelated_report.net_positions
        );
        assert_eq!(index.explain(VId(90)).unwrap().unwrap(), original_report);
    }

    #[test]
    fn fully_reversed_requires_zero_positions_in_every_dimension_and_unit() {
        let original = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(UnitId(1), 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(UnitId(1), 100)),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let dimension_leg = |side, unit, department, amount| {
            let mut leg = LegPayload::simple(side, VId(6000), Amount::new(unit, amount));
            leg.dimension_set = vec![(1, VId(department))];
            leg
        };
        let correction = sample_payload(
            EntryClass::REVISION,
            vec![
                dimension_leg(Side::Debit, UnitId(1), 1, 30),
                dimension_leg(Side::Credit, UnitId(1), 2, 30),
                dimension_leg(Side::Debit, UnitId(2), 2, 50),
                dimension_leg(Side::Credit, UnitId(2), 1, 50),
            ],
            vec![Supersession {
                target: original.entry_ref(VId(1)),
                kind: SupersessionKind::Revises,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let reverse = |target: &Entry, vid| {
            let mut legs = target.proposal.legs.clone();
            for leg in &mut legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
            sample_payload(
                EntryClass::REVERSAL,
                legs,
                vec![Supersession {
                    target: target.entry_ref(vid),
                    kind: SupersessionKind::Reverses,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap()
        };
        let original_reversal = reverse(&original, VId(1));
        let correction_reversal = reverse(&correction, VId(2));
        let entries = vec![
            (VId(1), original, CommitSeq(1)),
            (VId(2), correction, CommitSeq(2)),
            (VId(3), original_reversal, CommitSeq(3)),
            (VId(4), correction_reversal, CommitSeq(4)),
        ];
        let remaining = LineageIndex::new(&entries, Some(CommitSeq(3)))
            .explain(VId(1))
            .unwrap()
            .unwrap();
        assert!(!remaining.entries[0].live);
        assert!(!remaining.fully_reversed, "the correction still stands");
        let nonzero: Vec<_> = remaining
            .net_positions
            .iter()
            .filter(|position| position.net_debit != 0)
            .map(|position| {
                (
                    position.unit,
                    position.dimension_set.clone(),
                    position.net_debit,
                )
            })
            .collect();
        assert_eq!(
            nonzero,
            vec![
                (UnitId(1), vec![(1, VId(1))], 30),
                (UnitId(1), vec![(1, VId(2))], -30),
                (UnitId(2), vec![(1, VId(1))], -50),
                (UnitId(2), vec![(1, VId(2))], 50),
            ]
        );
        let neutralized = LineageIndex::new(&entries, None)
            .explain(VId(2))
            .unwrap()
            .unwrap();
        assert!(neutralized.fully_reversed);
        assert!(
            neutralized
                .net_positions
                .iter()
                .all(|position| position.net_debit == 0)
        );
    }

    #[test]
    fn native_cancellation_does_not_hide_surviving_functional_valuations() {
        let valued_legs = |base, debit, credit| {
            let mut debit =
                LegPayload::simple(Side::Debit, VId(debit), Amount::new(UnitId(2), 100));
            let mut credit =
                LegPayload::simple(Side::Credit, VId(credit), Amount::new(UnitId(2), 100));
            debit.base_amount = Some(Amount::new(UnitId(1), base));
            credit.base_amount = Some(Amount::new(UnitId(1), base));
            vec![debit, credit]
        };
        let original = sample_payload(
            EntryClass::ORIGINAL,
            valued_legs(100, 6000, 1000),
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let original_ref = original.entry_ref(VId(1));
        let correcting = |base, debit, credit| {
            sample_payload(
                EntryClass::REVISION,
                valued_legs(base, debit, credit),
                vec![Supersession {
                    target: original_ref,
                    kind: SupersessionKind::Revises,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap()
        };
        let first_delta = correcting(110, 6000, 1000);
        let second_delta = correcting(120, 1000, 6000);
        let reversal = sample_payload(
            EntryClass::REVERSAL,
            valued_legs(100, 1000, 6000),
            vec![Supersession {
                target: original_ref,
                kind: SupersessionKind::Reverses,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let entries = vec![
            (VId(1), original, CommitSeq(1)),
            (VId(2), first_delta, CommitSeq(2)),
            (VId(3), second_delta, CommitSeq(3)),
            (VId(4), reversal, CommitSeq(4)),
        ];
        let report = LineageIndex::new(&entries, None)
            .explain(VId(1))
            .unwrap()
            .unwrap();
        assert!(!report.entries[0].live);
        assert!(
            report
                .net_positions
                .iter()
                .all(|position| position.net_debit == 0)
        );
        assert!(
            !report.fully_reversed,
            "ten functional units still stand in each account"
        );

        let exact_pair = vec![entries[0].clone(), entries[3].clone()];
        assert!(
            LineageIndex::new(&exact_pair, None)
                .explain(VId(1))
                .unwrap()
                .unwrap()
                .fully_reversed
        );
    }

    #[test]
    fn a_neutral_original_is_not_a_fully_reversed_fact() {
        let original = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, VId(1000), Amount::new(UnitId(1), 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(UnitId(1), 100)),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let entries = vec![(VId(1), original, CommitSeq(1))];
        let report = LineageIndex::new(&entries, None)
            .explain(VId(1))
            .unwrap()
            .unwrap();
        assert_eq!(report.net_positions.len(), 1);
        assert_eq!(report.net_positions[0].net_debit, 0);
        assert!(report.entries[0].live);
        assert!(!report.fully_reversed);
    }

    #[test]
    fn lineage_refuses_overflow_in_recorded_valuation_positions() {
        let legs = |unit, base| {
            [(Side::Debit, VId(6000)), (Side::Credit, VId(1000))]
                .into_iter()
                .map(|(side, account)| {
                    let mut leg = LegPayload::simple(side, account, Amount::new(unit, 1));
                    leg.base_amount = Some(Amount::new(UnitId(1), base));
                    leg
                })
                .collect()
        };
        let original = sample_payload(EntryClass::ORIGINAL, legs(UnitId(2), i128::MAX), Vec::new())
            .seal(Vec::new(), None)
            .unwrap();
        let revision = sample_payload(
            EntryClass::REVISION,
            legs(UnitId(3), 1),
            vec![Supersession {
                target: original.entry_ref(VId(1)),
                kind: SupersessionKind::Revises,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let entries = vec![
            (VId(1), original, CommitSeq(1)),
            (VId(2), revision, CommitSeq(2)),
        ];
        assert!(
            LineageIndex::new(&entries, Some(CommitSeq(1)))
                .explain(VId(1))
                .unwrap()
                .is_some()
        );
        assert!(matches!(
            LineageIndex::new(&entries, None).explain(VId(1)),
            Err(PalimpsestError::Overflow)
        ));
    }

    #[test]
    fn lineage_index_keeps_pending_reservations_out_of_posted_net_positions() {
        let legs = |amount| {
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(UnitId(1), amount)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(UnitId(1), amount)),
            ]
        };
        let mut pending_payload = sample_payload(EntryClass::PENDING, legs(100), Vec::new());
        pending_payload.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        });
        let pending = pending_payload.seal(Vec::new(), None).unwrap();
        let target = pending.entry_ref(VId(1));
        let mut resolution_payload = sample_payload(
            EntryClass::RESOLUTION,
            legs(60),
            vec![Supersession {
                target,
                kind: SupersessionKind::Resolves,
                reason_code: 2,
            }],
        );
        resolution_payload.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(target),
            disposition: Some(Disposition::Posts {
                source_ordinals: vec![0, 1],
            }),
        });
        let resolution = resolution_payload.seal(Vec::new(), None).unwrap();
        let entries = vec![
            (VId(1), pending, CommitSeq(1)),
            (VId(2), resolution, CommitSeq(2)),
        ];
        let reserved = LineageIndex::new(&entries, Some(CommitSeq(1)))
            .explain(VId(1))
            .unwrap()
            .unwrap();
        assert!(reserved.net_positions.is_empty());
        assert!(!reserved.fully_reversed);
        let posted = LineageIndex::new(&entries, None)
            .explain(VId(2))
            .unwrap()
            .unwrap();
        assert_eq!(posted.entries.len(), 2);
        assert_eq!(posted.root_vid, VId(1));
        assert_eq!(posted.net_positions.len(), 2);
        assert_eq!(posted.net_positions[0].credits, 60);
        assert_eq!(posted.net_positions[0].net_debit, -60);
        assert_eq!(posted.net_positions[1].debits, 60);
        assert_eq!(posted.net_positions[1].net_debit, 60);
        assert!(!posted.fully_reversed);
    }

    #[test]
    fn indexed_lineage_checks_shared_ancestors_and_refuses_a_component_cycle() {
        let entry = |amount, supersession: Vec<Supersession>| {
            sample_payload(
                if supersession.is_empty() {
                    EntryClass::ORIGINAL
                } else {
                    EntryClass::REVISION
                },
                vec![
                    LegPayload::simple(Side::Debit, VId(6000), Amount::new(UnitId(1), amount)),
                    LegPayload::simple(Side::Credit, VId(1000), Amount::new(UnitId(1), amount)),
                ],
                supersession,
            )
            .seal(Vec::new(), None)
            .unwrap()
        };
        let edge = |target| Supersession {
            target,
            kind: SupersessionKind::Revises,
            reason_code: 2,
        };
        let root = entry(10, Vec::new());
        let left = entry(1, vec![edge(root.entry_ref(VId(80)))]);
        let right = entry(2, vec![edge(root.entry_ref(VId(80)))]);
        let join = entry(
            3,
            vec![
                edge(left.entry_ref(VId(10))),
                edge(right.entry_ref(VId(20))),
            ],
        );
        let join_ref = join.entry_ref(VId(5));
        let mut entries = vec![
            (VId(5), join, CommitSeq(4)),
            (VId(20), right, CommitSeq(3)),
            (VId(80), root, CommitSeq(1)),
            (VId(10), left, CommitSeq(2)),
            (VId(99), entry(7, Vec::new()), CommitSeq(5)),
        ];
        let report = LineageIndex::new(&entries, None)
            .explain(VId(5))
            .unwrap()
            .unwrap();
        assert_eq!(report.root_vid, VId(80));
        assert_eq!(report.entries.len(), 4);
        assert_eq!(
            report.net_positions[1].net_debit, 16,
            "count the shared ancestor once"
        );

        // Plant an invalid back edge after sealing to exercise the graph's
        // corruption refusal independently of the payload admission checker.
        entries[2].1.proposal.supersession.push(edge(join_ref));
        let corrupted = LineageIndex::new(&entries, None);
        assert!(matches!(
            corrupted.explain(VId(5)),
            Err(PalimpsestError::LineageCycle { .. })
        ));
        let unrelated = corrupted.explain(VId(99)).unwrap().unwrap();
        assert_eq!(unrelated.entries.len(), 1);
        assert_eq!(unrelated.net_positions[1].net_debit, 7);
    }

    #[test]
    fn long_reversal_lineage_uses_a_work_stack_and_preserves_historical_parity() {
        const REVERSALS: u32 = 16_384;
        let original = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(UnitId(1), 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(UnitId(1), 100)),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let mut entries = vec![(VId(1), original, CommitSeq(1))];
        for ordinal in 1..=REVERSALS {
            let (previous_vid, previous, _) = entries.last().unwrap();
            let mut legs = previous.proposal.legs.clone();
            for leg in &mut legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
            let reversal = sample_payload(
                EntryClass::REVERSAL,
                legs,
                vec![Supersession {
                    target: previous.entry_ref(*previous_vid),
                    kind: SupersessionKind::Reverses,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap();
            entries.push((
                VId(u128::from(ordinal) + 1),
                reversal,
                CommitSeq(u64::from(ordinal) + 1),
            ));
        }
        for (known_at, root_live, net) in [
            (CommitSeq(u64::from(REVERSALS)), false, 0),
            (CommitSeq(u64::from(REVERSALS) + 1), true, 100),
        ] {
            let report = LineageIndex::new(&entries, Some(known_at))
                .explain(VId(u128::from(known_at.0)))
                .unwrap()
                .unwrap();
            assert_eq!(report.root_vid, VId(1));
            assert_eq!(report.known_at, Some(known_at));
            assert_eq!(report.entries.len() as u64, known_at.0);
            assert_eq!(report.entries[0].live, root_live);
            assert_eq!(report.fully_reversed, !root_live);
            assert_eq!(report.replaced_by, None);
            for summary in &report.entries {
                assert_eq!(
                    summary.live,
                    (known_at.0 - summary.recorded_at.0).is_multiple_of(2),
                    "entry {:?} at {:?}",
                    summary.vid,
                    known_at
                );
            }
            assert_eq!(report.net_positions.len(), 2);
            assert_eq!(report.net_positions[0].net_debit, -net);
            assert_eq!(report.net_positions[1].net_debit, net);
        }
    }

    #[test]
    fn palimpsest_seq_map_monotonicity_and_translation() {
        let pairs = vec![
            SeqPair {
                source_seq: CommitSeq(2),
                source_marker: [0x11; 32],
                scratch_seq: CommitSeq(1),
            },
            SeqPair {
                source_seq: CommitSeq(5),
                source_marker: [0x22; 32],
                scratch_seq: CommitSeq(2),
            },
        ];
        assert!(seq_pairs_are_monotone(&pairs));
        assert_eq!(translate_seq(CommitSeq(6), &pairs, CommitSeq(1)), None);
        assert_eq!(
            translate_seq(CommitSeq(6), &pairs, CommitSeq(2)),
            Some(CommitSeq(1))
        );
        assert_eq!(
            translate_seq(CommitSeq(6), &pairs, CommitSeq(4)),
            Some(CommitSeq(1))
        );
        assert_eq!(
            translate_seq(CommitSeq(6), &pairs, CommitSeq(5)),
            Some(CommitSeq(2))
        );
        assert_eq!(translate_seq(CommitSeq(6), &pairs, CommitSeq(7)), None);
    }

    #[test]
    fn palimpsest_reversal_ancestry_detects_reversed_ancestor() {
        let e1 = VId(1);
        let e2 = VId(2);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            e1,
            SupersessionNode {
                vid: e1,
                class: EntryClass::ORIGINAL,
                supersedes: None,
            },
        );
        nodes.insert(
            e2,
            SupersessionNode {
                vid: e2,
                class: EntryClass::RECLASSIFICATION,
                supersedes: Some(e1),
            },
        );
        let mut reversed = BTreeSet::new();
        assert_eq!(validate_unreversed_ancestry(&nodes, &reversed, e2), Ok(()));
        reversed.insert(e1);
        assert_eq!(validate_unreversed_ancestry(&nodes, &reversed, e2), Err(e1));
    }

    #[test]
    fn every_supersession_kind_maps_to_registered_netting_law_and_computes_net_effect() {
        let classes = EntryClasses::embedded().expect("entry_classes.toml");
        let sup_reg = SupersessionKinds::embedded(&classes).expect("supersession_kinds.toml");
        for kind in [
            SupersessionKind::Reverses,
            SupersessionKind::Replaces,
            SupersessionKind::Reclassifies,
            SupersessionKind::Revises,
            SupersessionKind::Restates,
            SupersessionKind::Resolves,
        ] {
            let law = netting_law_for(kind);
            let row = sup_reg.by_tag(kind as u8).expect("registered kind");
            assert_eq!(row.netting_law, law.as_str());
        }

        // Build a lineage chain: E1 (Original: Dr 6000 100, Cr 1000 100)
        // -> E2 (Reversal of E1) + E3 (Replacement of E1: Dr 6100 100, Cr 1000 100)
        // -> E4 (Reclassification of E3: Cr 6100 40, Dr 6200 40)
        let usd = UnitId(1);
        let e1_vid = VId(10);
        let e1 = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let e1_ref = e1.entry_ref(e1_vid);

        let e2_vid = VId(11);
        let e2 = sample_payload(
            EntryClass::REVERSAL,
            vec![
                LegPayload::simple(Side::Credit, VId(6000), Amount::new(usd, 100)),
                LegPayload::simple(Side::Debit, VId(1000), Amount::new(usd, 100)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Reverses,
                target: e1_ref,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();

        let e3_vid = VId(12);
        let e3 = sample_payload(
            EntryClass::REPLACEMENT,
            vec![
                LegPayload::simple(Side::Debit, VId(6100), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Replaces,
                target: e1_ref,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let e3_ref = e3.entry_ref(e3_vid);

        validate_replacement_pair(&e1.proposal, e1_ref, &e2.proposal, &e3.proposal)
            .expect("valid replacement pair");

        let e4_vid = VId(13);
        let e4 = sample_payload(
            EntryClass::RECLASSIFICATION,
            vec![
                LegPayload::simple(Side::Credit, VId(6100), Amount::new(usd, 40)),
                LegPayload::simple(Side::Debit, VId(6200), Amount::new(usd, 40)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Reclassifies,
                target: e3_ref,
                reason_code: 3,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();

        validate_reclassification(&e3.proposal, e3_ref, &e4.proposal)
            .expect("valid reclassification");

        let entries = vec![
            (e1_vid, e1, CommitSeq(1)),
            (e2_vid, e2, CommitSeq(2)),
            (e3_vid, e3, CommitSeq(2)),
            (e4_vid, e4, CommitSeq(3)),
        ];

        let report = explain_lineage(&entries, e1_vid, None)
            .expect("lineage ok")
            .expect("found");
        assert_eq!(report.root_vid, e1_vid);
        assert_eq!(report.replaced_by, Some(e3_vid));
        assert!(!report.fully_reversed);
        assert_eq!(report.entries.len(), 4);

        let by_acct: BTreeMap<VId, i128> = report
            .net_positions
            .iter()
            .map(|p| (p.account_ref, p.net_debit))
            .collect();
        assert_eq!(by_acct.get(&VId(1000)), Some(&-100));
        assert_eq!(by_acct.get(&VId(6000)), Some(&0));
        assert_eq!(by_acct.get(&VId(6100)), Some(&60));
        assert_eq!(by_acct.get(&VId(6200)), Some(&40));
        // No entry in this chain reverses a reversal.
        assert!(report.entries.iter().all(|e| !e.reverses_reversal));
    }

    /// Plan §8.2: reversing a Reversal revives the original by parity, and
    /// the lineage flags exactly that entry (fa-s3wz).
    #[test]
    fn lineage_flags_reverse_of_reverse() {
        let usd = UnitId(1);
        let rent = vec![
            LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
        ];
        let swapped = vec![
            LegPayload::simple(Side::Credit, VId(6000), Amount::new(usd, 100)),
            LegPayload::simple(Side::Debit, VId(1000), Amount::new(usd, 100)),
        ];
        let original = sample_payload(EntryClass::ORIGINAL, rent.clone(), Vec::new())
            .seal(Vec::new(), None)
            .unwrap();
        let reverses = |target, legs| {
            sample_payload(
                EntryClass::REVERSAL,
                legs,
                vec![Supersession {
                    kind: SupersessionKind::Reverses,
                    target,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap()
        };
        let reversal = reverses(original.entry_ref(VId(10)), swapped);
        let revival = reverses(reversal.entry_ref(VId(11)), rent);
        // The Reversal itself is a registered reversible target.
        check_target_reversible(&reversal.proposal).expect("a Reversal is reversible");
        let entries = vec![
            (VId(10), original, CommitSeq(1)),
            (VId(11), reversal, CommitSeq(2)),
            (VId(12), revival, CommitSeq(3)),
        ];
        let report = explain_lineage(&entries, VId(12), None)
            .expect("lineage ok")
            .expect("found");
        let flags: Vec<_> = report
            .entries
            .iter()
            .map(|e| (e.vid, e.live, e.reverses_reversal))
            .collect();
        assert_eq!(
            flags,
            [
                (VId(10), true, false),
                (VId(11), false, false),
                (VId(12), true, true),
            ]
        );
        assert!(!report.fully_reversed, "the original is live again");
        let net: BTreeMap<VId, i128> = report
            .net_positions
            .iter()
            .map(|p| (p.account_ref, p.net_debit))
            .collect();
        assert_eq!(net.get(&VId(6000)), Some(&100));
        assert_eq!(net.get(&VId(1000)), Some(&-100));
    }

    #[test]
    fn a_reclassification_conserves_what_it_moves_per_unit_and_side() {
        let usd = UnitId(0);
        let eur = UnitId(1);
        let leg = |side, account, unit, amount| {
            LegPayload::simple(side, VId(account), Amount::new(unit, amount))
        };
        let target = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                leg(Side::Debit, 6000, usd, 100),
                leg(Side::Credit, 1000, usd, 100),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let target_ref = target.entry_ref(VId(10));
        let reclass = |legs| {
            sample_payload(
                EntryClass::RECLASSIFICATION,
                legs,
                vec![Supersession {
                    kind: SupersessionKind::Reclassifies,
                    target: target_ref,
                    reason_code: 3,
                }],
            )
        };
        for invalid in [
            vec![
                leg(Side::Credit, 6000, usd, 1),
                leg(Side::Debit, 6100, usd, 1),
                leg(Side::Debit, 6200, usd, 50_000),
                leg(Side::Credit, 1000, usd, 50_000),
            ],
            vec![
                leg(Side::Credit, 6000, usd, 40),
                leg(Side::Debit, 1000, usd, 40),
                leg(Side::Debit, 6100, eur, 40),
                leg(Side::Credit, 1100, eur, 40),
            ],
        ] {
            let error = validate_reclassification(&target.proposal, target_ref, &reclass(invalid))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    PalimpsestError::ReclassificationMove(
                        ReclassificationError::NotConserved { .. }
                    )
                ),
                "{error}"
            );
            assert!(error.to_string().contains("target releases"), "{error}");
        }
        let valid = reclass(vec![
            leg(Side::Credit, 6000, usd, 10),
            leg(Side::Credit, 6000, usd, 60),
            leg(Side::Debit, 6100, usd, 20),
            leg(Side::Debit, 6200, usd, 50),
            leg(Side::Debit, 1000, usd, 30),
            leg(Side::Credit, 1100, usd, 30),
        ]);
        validate_reclassification(&target.proposal, target_ref, &valid).unwrap();
    }

    #[test]
    fn unpaired_replacement_and_over_reclassification_are_refused() {
        let usd = UnitId(1);
        let e1_vid = VId(10);
        let e1 = sample_payload(
            EntryClass::ORIGINAL,
            vec![
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
            ],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let e1_ref = e1.entry_ref(e1_vid);

        let e3_vid = VId(12);
        let e3 = sample_payload(
            EntryClass::REPLACEMENT,
            vec![
                LegPayload::simple(Side::Debit, VId(6100), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Replaces,
                target: e1_ref,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();

        // Unpaired replacement in lineage (no Reversal of e1) is refused!
        let err = explain_lineage(
            &[
                (e1_vid, e1.clone(), CommitSeq(1)),
                (e3_vid, e3, CommitSeq(2)),
            ],
            e1_vid,
            None,
        )
        .expect_err("unpaired replacement must fail");
        assert!(matches!(
            err,
            PalimpsestError::UnpairedReplacement {
                replacement_vid: VId(12),
                target_vid: VId(10)
            }
        ));

        // Reclassification exceeding the target leg's amount is refused!
        let bad_reclass = sample_payload(
            EntryClass::RECLASSIFICATION,
            vec![
                LegPayload::simple(Side::Credit, VId(6000), Amount::new(usd, 150)),
                LegPayload::simple(Side::Debit, VId(6200), Amount::new(usd, 150)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Reclassifies,
                target: e1_ref,
                reason_code: 3,
            }],
        );
        let err = validate_reclassification(&e1.proposal, e1_ref, &bad_reclass)
            .expect_err("over-reclassification must fail");
        assert!(err.to_string().contains("exceeds target amount"), "{err}");

        // A move back into the account and dimensions it leaves moves
        // nothing, so it is refused (fa-xvba).
        let back = sample_payload(
            EntryClass::RECLASSIFICATION,
            vec![
                LegPayload::simple(Side::Credit, VId(6000), Amount::new(usd, 10)),
                LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 10)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Reclassifies,
                target: e1_ref,
                reason_code: 3,
            }],
        );
        let err = validate_reclassification(&e1.proposal, e1_ref, &back)
            .expect_err("a move back is no reclassification");
        assert!(err.to_string().contains("moves amount back"), "{err}");
    }

    /// A Replacement that keeps the native legs but values them at a
    /// corrected rate replaces something: it is the documented route for an
    /// FX correction, since a Reversal never reprices. One identical in both
    /// amount and value still replaces nothing.
    #[test]
    fn a_rate_only_replacement_is_a_replacement() {
        let usd = UnitId(1);
        let eur = UnitId(2);
        let leg = |side, account, base| {
            let mut leg = LegPayload::simple(side, VId(account), Amount::new(eur, 100));
            leg.base_amount = Some(Amount::new(usd, base));
            leg
        };
        let target = sample_payload(
            EntryClass::ORIGINAL,
            vec![leg(Side::Debit, 6000, 110), leg(Side::Credit, 1000, 110)],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let target_ref = target.entry_ref(VId(20));
        let reversal = sample_payload(
            EntryClass::REVERSAL,
            vec![leg(Side::Credit, 6000, 110), leg(Side::Debit, 1000, 110)],
            vec![Supersession {
                kind: SupersessionKind::Reverses,
                target: target_ref,
                reason_code: 2,
            }],
        )
        .seal(Vec::new(), None)
        .unwrap();
        let replacement_at = |base| {
            sample_payload(
                EntryClass::REPLACEMENT,
                vec![leg(Side::Debit, 6000, base), leg(Side::Credit, 1000, base)],
                vec![Supersession {
                    kind: SupersessionKind::Replaces,
                    target: target_ref,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap()
        };
        validate_replacement_pair(
            &target.proposal,
            target_ref,
            &reversal.proposal,
            &replacement_at(108).proposal,
        )
        .expect("a corrected rate is a replacement");
        let error = validate_replacement_pair(
            &target.proposal,
            target_ref,
            &reversal.proposal,
            &replacement_at(110).proposal,
        )
        .unwrap_err();
        assert!(
            matches!(&error, PalimpsestError::InvalidReplacementPair(m) if m.contains("nothing is replaced")),
            "{error:?}"
        );
    }

    /// The legs of a payment may be right and its day, its period or the bill
    /// it settles wrong. Each alone is a correction; repeating all of them
    /// replaces nothing.
    #[test]
    fn the_same_legs_on_another_day_or_for_another_item_are_a_replacement() {
        let usd = UnitId(1);
        let bill = |vid| {
            sample_payload(
                EntryClass::ORIGINAL,
                vec![
                    LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 100)),
                    LegPayload::simple(Side::Credit, VId(2000), Amount::new(usd, 100)),
                ],
                Vec::new(),
            )
            .seal(Vec::new(), None)
            .unwrap()
            .entry_ref(VId(vid))
        };
        let legs = |paid| {
            let mut payable = LegPayload::simple(Side::Debit, VId(2000), Amount::new(usd, 100));
            payable.settles = vec![Settlement {
                target: paid,
                ordinal: 1,
                amount: Amount::new(usd, 100),
            }];
            vec![
                LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
                payable,
            ]
        };
        let target = sample_payload(EntryClass::ORIGINAL, legs(bill(10)), Vec::new())
            .seal(Vec::new(), None)
            .unwrap();
        let target_ref = target.entry_ref(VId(20));
        let cites = |kind| {
            vec![Supersession {
                kind,
                target: target_ref,
                reason_code: 3,
            }]
        };
        let reversal = sample_payload(
            EntryClass::REVERSAL,
            vec![
                LegPayload::simple(Side::Debit, VId(1000), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(2000), Amount::new(usd, 100)),
            ],
            cites(SupersessionKind::Reverses),
        );
        let same = sample_payload(
            EntryClass::REPLACEMENT,
            legs(bill(10)),
            cites(SupersessionKind::Replaces),
        );
        let mut another_day = same.clone();
        another_day.effective_date = DateDay::from_ymd(2026, 3, 16).unwrap();
        let mut another_period = same.clone();
        another_period.effective_period = Some(PeriodRef {
            calendar: "FY".into(),
            code: "FY2026-P13".into(),
        });
        let mut another_bill = same.clone();
        another_bill.legs = legs(bill(11));
        let judged = |replacement: &EntryPayload| {
            validate_replacement_pair(&target.proposal, target_ref, &reversal, replacement)
        };
        for corrected in [&another_day, &another_period, &another_bill] {
            judged(corrected).expect("one wrong fact is corrected");
        }
        let error = judged(&same).unwrap_err();
        assert!(
            matches!(&error, PalimpsestError::InvalidReplacementPair(m) if m.contains("nothing is replaced")),
            "{error:?}"
        );
    }

    /// A Replacement is reversible, so it can be reversed and replaced in
    /// turn. The lineage names the live replacement at the end of that chain
    /// and is not fully reversed while it stands; it is once that last
    /// replacement is reversed too.
    #[test]
    fn lineage_names_the_live_replacement_at_the_end_of_a_replacement_chain() {
        let usd = UnitId(1);
        let legs = |debit: u128, credit: u128| {
            vec![
                LegPayload::simple(Side::Debit, VId(debit), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(credit), Amount::new(usd, 100)),
            ]
        };
        let entry = |class, legs, supersession: Vec<Supersession>| {
            sample_payload(class, legs, supersession)
                .seal(Vec::new(), None)
                .unwrap()
        };
        let edge = |kind, target| Supersession {
            kind,
            target,
            reason_code: 2,
        };
        let original = entry(EntryClass::ORIGINAL, legs(6000, 1000), Vec::new());
        let original_ref = original.entry_ref(VId(30));
        let rev1 = entry(
            EntryClass::REVERSAL,
            legs(1000, 6000),
            vec![edge(SupersessionKind::Reverses, original_ref)],
        );
        let rep1 = entry(
            EntryClass::REPLACEMENT,
            legs(6100, 1000),
            vec![edge(SupersessionKind::Replaces, original_ref)],
        );
        let rep1_ref = rep1.entry_ref(VId(32));
        let rev2 = entry(
            EntryClass::REVERSAL,
            legs(1000, 6100),
            vec![edge(SupersessionKind::Reverses, rep1_ref)],
        );
        let rep2 = entry(
            EntryClass::REPLACEMENT,
            legs(6200, 1000),
            vec![edge(SupersessionKind::Replaces, rep1_ref)],
        );
        let rep2_ref = rep2.entry_ref(VId(34));
        let mut entries = vec![
            (VId(30), original, CommitSeq(1)),
            (VId(31), rev1, CommitSeq(2)),
            (VId(32), rep1, CommitSeq(2)),
            (VId(33), rev2, CommitSeq(3)),
            (VId(34), rep2, CommitSeq(3)),
        ];
        for queried in [VId(30), VId(34)] {
            let report = explain_lineage(&entries, queried, None)
                .expect("lineage ok")
                .expect("found");
            assert_eq!(report.root_vid, VId(30));
            assert_eq!(report.replaced_by, Some(VId(34)));
            assert!(!report.fully_reversed);
            let net: BTreeMap<VId, i128> = report
                .net_positions
                .iter()
                .map(|p| (p.account_ref, p.net_debit))
                .collect();
            assert_eq!(net.get(&VId(6200)), Some(&100));
            assert_eq!(net.get(&VId(6100)), Some(&0));
            assert_eq!(net.get(&VId(6000)), Some(&0));
        }
        let rev3 = entry(
            EntryClass::REVERSAL,
            legs(1000, 6200),
            vec![edge(SupersessionKind::Reverses, rep2_ref)],
        );
        entries.push((VId(35), rev3, CommitSeq(4)));
        let report = explain_lineage(&entries, VId(30), None)
            .expect("lineage ok")
            .expect("found");
        assert_eq!(report.replaced_by, None);
        assert!(report.fully_reversed);
    }

    /// A Reversal never reprices (plan §4.4, §8.2): changing functional
    /// `base_amount` on a reversal must be rejected by both `is_exact_side_swap`
    /// and `validate_replacement_pair`.
    #[test]
    fn is_exact_side_swap_and_replacement_pair_reject_repriced_reversal() {
        let usd = UnitId(1);
        let eur = UnitId(2);
        let leg = |side, account, base| {
            let mut leg = LegPayload::simple(side, VId(account), Amount::new(eur, 100));
            leg.base_amount = Some(Amount::new(usd, base));
            leg
        };
        let target = sample_payload(
            EntryClass::ORIGINAL,
            vec![leg(Side::Debit, 6000, 110), leg(Side::Credit, 1000, 110)],
            Vec::new(),
        )
        .seal(Vec::new(), None)
        .unwrap();
        let target_ref = target.entry_ref(VId(40));

        let repriced_rev = sample_payload(
            EntryClass::REVERSAL,
            vec![leg(Side::Credit, 6000, 108), leg(Side::Debit, 1000, 108)],
            vec![Supersession {
                kind: SupersessionKind::Reverses,
                target: target_ref,
                reason_code: 2,
            }],
        );
        let unvalued_rev = sample_payload(
            EntryClass::REVERSAL,
            vec![
                LegPayload::simple(Side::Credit, VId(6000), Amount::new(eur, 100)),
                LegPayload::simple(Side::Debit, VId(1000), Amount::new(eur, 100)),
            ],
            vec![Supersession {
                kind: SupersessionKind::Reverses,
                target: target_ref,
                reason_code: 2,
            }],
        );
        let replacement = sample_payload(
            EntryClass::REPLACEMENT,
            vec![leg(Side::Debit, 6000, 108), leg(Side::Credit, 1000, 108)],
            vec![Supersession {
                kind: SupersessionKind::Replaces,
                target: target_ref,
                reason_code: 2,
            }],
        );

        assert!(!is_exact_side_swap(
            &target.proposal.legs,
            &repriced_rev.legs
        ));
        assert!(!is_exact_side_swap(
            &target.proposal.legs,
            &unvalued_rev.legs
        ));
        for bad_rev in [&repriced_rev, &unvalued_rev] {
            let err =
                validate_replacement_pair(&target.proposal, target_ref, bad_rev, &replacement)
                    .expect_err("repriced reversal must be refused");
            assert!(
                matches!(&err, PalimpsestError::InvalidReplacementPair(m) if m.contains("exact side-swap")),
                "{err:?}"
            );
        }
    }

    /// When a reversed entry is revived by reversing its reversal and then
    /// reversed a second time, `explain_lineage` must match the kernel's
    /// `entry_stands` parity regardless of `VId` ordering (VIds are arbitrary).
    #[test]
    fn lineage_tracks_revival_followed_by_re_reversal_regardless_of_vid_order() {
        let usd = UnitId(1);
        let rent = vec![
            LegPayload::simple(Side::Debit, VId(6000), Amount::new(usd, 100)),
            LegPayload::simple(Side::Credit, VId(1000), Amount::new(usd, 100)),
        ];
        let swapped = vec![
            LegPayload::simple(Side::Credit, VId(6000), Amount::new(usd, 100)),
            LegPayload::simple(Side::Debit, VId(1000), Amount::new(usd, 100)),
        ];
        let reverses = |target, legs| {
            sample_payload(
                EntryClass::REVERSAL,
                legs,
                vec![Supersession {
                    kind: SupersessionKind::Reverses,
                    target,
                    reason_code: 2,
                }],
            )
            .seal(Vec::new(), None)
            .unwrap()
        };

        // Test both VId(R3) < VId(R1) and VId(R3) > VId(R1).
        for (r1_vid, r2_vid, r3_vid) in
            [(VId(100), VId(101), VId(20)), (VId(20), VId(21), VId(100))]
        {
            let e1_vid = VId(10);
            let e1 = sample_payload(EntryClass::ORIGINAL, rent.clone(), Vec::new())
                .seal(Vec::new(), None)
                .unwrap();
            let r1 = reverses(e1.entry_ref(e1_vid), swapped.clone());
            let r2 = reverses(r1.entry_ref(r1_vid), rent.clone());
            let r3 = reverses(e1.entry_ref(e1_vid), swapped.clone());
            let entries = vec![
                (e1_vid, e1, CommitSeq(1)),
                (r1_vid, r1, CommitSeq(2)),
                (r2_vid, r2, CommitSeq(3)),
                (r3_vid, r3, CommitSeq(4)),
            ];

            // Known-at progression across seq 1..=4: live, reversed, revived, re-reversed.
            for (seq, expected_live, expected_net) in [
                (CommitSeq(1), true, 100),
                (CommitSeq(2), false, 0),
                (CommitSeq(3), true, 100),
                (CommitSeq(4), false, 0),
            ] {
                let report = explain_lineage(&entries, e1_vid, Some(seq))
                    .expect("lineage ok")
                    .expect("found");
                let e1_summary = report
                    .entries
                    .iter()
                    .find(|s| s.vid == e1_vid)
                    .expect("root present");
                assert_eq!(
                    e1_summary.live, expected_live,
                    "seq={seq:?} r1={r1_vid:?} r3={r3_vid:?}"
                );
                assert_eq!(report.fully_reversed, !expected_live, "seq={seq:?}");
                let net: BTreeMap<VId, i128> = report
                    .net_positions
                    .iter()
                    .map(|p| (p.account_ref, p.net_debit))
                    .collect();
                assert_eq!(net.get(&VId(6000)), Some(&expected_net), "seq={seq:?}");
                assert_eq!(net.get(&VId(1000)), Some(&-expected_net), "seq={seq:?}");
            }
        }
    }

    /// A root replaced by `(R1, P1)`, whose `P1` is reversed and `R1` is
    /// reversed (reviving root), and then replaced again by `(R4, P2)`, must
    /// keep both paired reversals and both replacements regardless of `VId`
    /// ordering: no spurious `UnpairedReplacement` error, and `replaced_by`
    /// reports the live `P2`.
    #[test]
    fn lineage_tracks_multiple_reversals_and_replacements_on_revived_root() {
        let usd = UnitId(1);
        let legs = |debit: u128, credit: u128| {
            vec![
                LegPayload::simple(Side::Debit, VId(debit), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(credit), Amount::new(usd, 100)),
            ]
        };
        let entry = |class, legs, supersession: Vec<Supersession>| {
            sample_payload(class, legs, supersession)
                .seal(Vec::new(), None)
                .unwrap()
        };
        let edge = |kind, target| Supersession {
            kind,
            target,
            reason_code: 2,
        };

        for (r1_vid, p1_vid, r4_vid, p2_vid) in [
            (VId(20), VId(21), VId(200), VId(201)),
            (VId(200), VId(201), VId(20), VId(21)),
            (VId(20), VId(201), VId(200), VId(21)),
            (VId(200), VId(21), VId(20), VId(201)),
        ] {
            let e1_vid = VId(10);
            let r2_vid = VId(300);
            let r3_vid = VId(301);

            let e1 = entry(EntryClass::ORIGINAL, legs(6000, 1000), Vec::new());
            let e1_ref = e1.entry_ref(e1_vid);
            let r1 = entry(
                EntryClass::REVERSAL,
                legs(1000, 6000),
                vec![edge(SupersessionKind::Reverses, e1_ref)],
            );
            let p1 = entry(
                EntryClass::REPLACEMENT,
                legs(6100, 1000),
                vec![edge(SupersessionKind::Replaces, e1_ref)],
            );
            let r2 = entry(
                EntryClass::REVERSAL,
                legs(1000, 6100),
                vec![edge(SupersessionKind::Reverses, p1.entry_ref(p1_vid))],
            );
            let r3 = entry(
                EntryClass::REVERSAL,
                legs(6000, 1000),
                vec![edge(SupersessionKind::Reverses, r1.entry_ref(r1_vid))],
            );
            let r4 = entry(
                EntryClass::REVERSAL,
                legs(1000, 6000),
                vec![edge(SupersessionKind::Reverses, e1_ref)],
            );
            let p2 = entry(
                EntryClass::REPLACEMENT,
                legs(6200, 1000),
                vec![edge(SupersessionKind::Replaces, e1_ref)],
            );

            let entries = vec![
                (e1_vid, e1, CommitSeq(1)),
                (r1_vid, r1, CommitSeq(2)),
                (p1_vid, p1, CommitSeq(2)),
                (r2_vid, r2, CommitSeq(3)),
                (r3_vid, r3, CommitSeq(4)),
                (r4_vid, r4, CommitSeq(5)),
                (p2_vid, p2, CommitSeq(5)),
            ];

            let report = explain_lineage(&entries, e1_vid, None)
                .expect("paired replacements remain valid under all VId orderings")
                .expect("found");
            assert_eq!(report.root_vid, e1_vid);
            assert_eq!(report.replaced_by, Some(p2_vid));
            assert!(!report.fully_reversed);
            let live_by_vid: BTreeMap<VId, bool> =
                report.entries.iter().map(|s| (s.vid, s.live)).collect();
            assert!(!live_by_vid[&e1_vid]);
            assert!(!live_by_vid[&r1_vid]);
            assert!(!live_by_vid[&p1_vid]);
            assert!(live_by_vid[&r2_vid]);
            assert!(live_by_vid[&r3_vid]);
            assert!(live_by_vid[&r4_vid]);
            assert!(live_by_vid[&p2_vid]);

            let net: BTreeMap<VId, i128> = report
                .net_positions
                .iter()
                .map(|p| (p.account_ref, p.net_debit))
                .collect();
            assert_eq!(net.get(&VId(6000)), Some(&0));
            assert_eq!(net.get(&VId(6100)), Some(&0));
            assert_eq!(net.get(&VId(6200)), Some(&100));
            assert_eq!(net.get(&VId(1000)), Some(&-100));
        }
    }

    #[test]
    fn lineage_refuses_second_replacement_reusing_a_consumed_or_revived_reversal() {
        let usd = UnitId(1);
        let legs = |debit: u128, credit: u128| {
            vec![
                LegPayload::simple(Side::Debit, VId(debit), Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, VId(credit), Amount::new(usd, 100)),
            ]
        };
        let entry = |class, legs, supersession: Vec<Supersession>| {
            sample_payload(class, legs, supersession)
                .seal(Vec::new(), None)
                .unwrap()
        };
        let edge = |kind, target| Supersession {
            kind,
            target,
            reason_code: 2,
        };

        let e1_vid = VId(10);
        let r1_vid = VId(11);
        let p1_vid = VId(12);
        let r2_vid = VId(13);
        let r3_vid = VId(14);
        let p2_vid = VId(15);

        let e1 = entry(EntryClass::ORIGINAL, legs(6000, 1000), Vec::new());
        let e1_ref = e1.entry_ref(e1_vid);
        let r1 = entry(
            EntryClass::REVERSAL,
            legs(1000, 6000),
            vec![edge(SupersessionKind::Reverses, e1_ref)],
        );
        let p1 = entry(
            EntryClass::REPLACEMENT,
            legs(6100, 1000),
            vec![edge(SupersessionKind::Replaces, e1_ref)],
        );
        let r2 = entry(
            EntryClass::REVERSAL,
            legs(1000, 6100),
            vec![edge(SupersessionKind::Reverses, p1.entry_ref(p1_vid))],
        );
        let r3 = entry(
            EntryClass::REVERSAL,
            legs(6000, 1000),
            vec![edge(SupersessionKind::Reverses, r1.entry_ref(r1_vid))],
        );
        let p2 = entry(
            EntryClass::REPLACEMENT,
            legs(6200, 1000),
            vec![edge(SupersessionKind::Replaces, e1_ref)],
        );

        // Negative 1: two Replacements sharing one single Reversal must fail.
        let double_rep = vec![
            (e1_vid, e1.clone(), CommitSeq(1)),
            (r1_vid, r1.clone(), CommitSeq(2)),
            (p1_vid, p1.clone(), CommitSeq(2)),
            (p2_vid, p2.clone(), CommitSeq(2)),
        ];
        assert_eq!(
            explain_lineage(&double_rep, e1_vid, None),
            Err(PalimpsestError::UnpairedReplacement {
                replacement_vid: p2_vid,
                target_vid: e1_vid,
            })
        );

        // Negative 2: Replacement after an earlier Reversal was reversed (root revived)
        // with no new paired Reversal must fail.
        let revived_unpaired = vec![
            (e1_vid, e1.clone(), CommitSeq(1)),
            (r1_vid, r1.clone(), CommitSeq(2)),
            (r3_vid, r3.clone(), CommitSeq(3)),
            (p2_vid, p2.clone(), CommitSeq(4)),
        ];
        assert_eq!(
            explain_lineage(&revived_unpaired, e1_vid, None),
            Err(PalimpsestError::UnpairedReplacement {
                replacement_vid: p2_vid,
                target_vid: e1_vid,
            })
        );

        // Negative 3: after (r1, p1), reversing p1 and r1 (reviving e1) and then
        // posting p2 without r4 must fail.
        let revived_after_pair = vec![
            (e1_vid, e1, CommitSeq(1)),
            (r1_vid, r1, CommitSeq(2)),
            (p1_vid, p1, CommitSeq(2)),
            (r2_vid, r2, CommitSeq(3)),
            (r3_vid, r3, CommitSeq(4)),
            (p2_vid, p2, CommitSeq(5)),
        ];
        assert_eq!(
            explain_lineage(&revived_after_pair, e1_vid, None),
            Err(PalimpsestError::UnpairedReplacement {
                replacement_vid: p2_vid,
                target_vid: e1_vid,
            })
        );
    }
}
