//! Time evidence and the expiry sweep (plan §5.4, §7.1a).
//!
//! **Ticks.** Instants enter the book only as journaled `TimeControl`
//! entries carrying `ControlPayload::TimeTick` (plan §7.1a). The kernel never
//! reads a clock: the caller (the daemon, under its time capability) supplies
//! the observation, and [`record_tick`] refuses one that does not strictly
//! follow the book's latest tick. The latest tick rides the book root as
//! `latest_tick` (`observed_utc_ns ‖ tick entry vid`), moved by
//! compare-and-set, so every reader of "now" in a transaction holds a point
//! witness of it.
//!
//! **Timed holds.** A `Pending` with `timeout_ns` anchors on the latest tick
//! in the strictly preceding committed prefix — the root's `latest_tick` as
//! of the commit before the hold's own ([`tick_before`]) — so the anchor is
//! derived from the hold's journal position, never stored in its proposal.
//! The posting kernel witnesses `latest_tick` when it admits a timed hold (a
//! tick that commits first is a first-committer-wins conflict), and a tick
//! never shares a commit with a hold. `deadline = anchor + timeout_ns`
//! (checked); the hold is *due* once a committed tick has
//! `observed_utc_ns ≥ deadline`.
//!
//! **The sweep.** [`sweep_batch`] expires due holds in the commit order of
//! the holds, at most `max_batch` (≤ `max_batch_entries`) per transaction.
//! Each batch commits its `Resolution(Expires { at_tick })` entries — each
//! at the hold's derived resolution identity, so a manual void racing the
//! sweep is an `AlreadyLive` point conflict, never a double release — and
//! one `SweepControl` entry carrying `ControlPayload::SweepCursor`, whose
//! position also rides the book root as `sweep_cursor` (`tick vid ‖ last
//! pending vid`). A later batch under the same tick continues after the
//! cursor; a new tick starts a new epoch from the first due hold. A due hold
//! the batch bound left behind is still pending in every register and is
//! reported by [`due_holds`] until a batch expires it.
//!
//! **Routing.** An `Expires` is dated in its hold's own period (its date and
//! discriminator), so it releases the reservation cells the hold reserved;
//! Appendix C admits a release in every state but `Future`, so a hold whose
//! period has since closed or locked is still released, unconditionally,
//! and closing or locking a period never waits on its holds.

use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet};

use fa_model::limits::{MAX_BATCH_ENTRIES, MAX_CLOCK_SKEW_NS};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Disposition, Entry, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
    Id128, Oid, Pending, Reader, SupersessionKind, Writer, entry_mirrors, entry_vid, period_vid,
};
use fa_money::Side;
use fa_policy::{Intent, Party};
/// The capability vocabulary a sweep request is built from (the sweep's
/// capability is a `Profile::System` one holding `Op::Post`).
pub use fa_policy::{Op, Profile};
use fa_registry::{Admissibility, Decision};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_delta_types::{DeltaRow, IndexError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::genesis::BookContext;
use crate::limit::{self, LimitCell, LimitScope, Movement};
use crate::policy;
use crate::post::{Capability, Identity, Posted, recorded_or_conflict};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{
    AccountRow, ScalarReads, book_root, bytes, edge_id, prop, resolution_vid, reversal_vid,
    scalar_bytes, state_from_scalar, stored_scalar, sweep_cursor_vid, sweep_index_page_vid,
    sweep_index_vid,
};

/// Fixed page size for the disposable `SweepIndex` (FA-CFG-02).
pub const SWEEP_INDEX_PAGE_SIZE: usize = 64;

const SWEEP_INDEX_MAGIC: &[u8; 4] = b"FASI";
const SWEEP_INDEX_PAGE_MAGIC: &[u8; 4] = b"FASP";
const SWEEP_INDEX_VERSION: u16 = 1;

/// `TimeEvidence.source`: the daemon's clock (plan §7.1a). With
/// [`SOURCE_COMMAND_CLOCK`] and [`SOURCE_CONFIRMED_CLOCK`] the only sources
/// the kernel admits; `AuthorityDocument` and `SubstrateMarker` land with
/// their evidence rules (Appendix H R-HLC).
pub const SOURCE_DAEMON_CLOCK: u8 = 0;

/// `TimeEvidence.source`: the clock of the host that ran one command (`fa
/// sweep now` without a daemon, `fa-r8zg.33`). It corroborates two samples of
/// its own; a daemon corroborates against its startup baseline.
pub const SOURCE_COMMAND_CLOCK: u8 = 3;

/// `TimeEvidence.source`: a command's clock, read after a person confirmed
/// that a [`ClockGap`] really passed (`fa schedule confirm-clock`,
/// `fa-r8zg.56`). Its entry names the person and its description the reason.
pub const SOURCE_CONFIRMED_CLOCK: u8 = 4;

/// `SweepCursor.sweep_kind` / `EntryOrigin::Sweep.sweep_kind`: the expiry
/// sweep (scheduled reversals take the next kind).
pub const SWEEP_EXPIRY: u8 = 1;

const NS_PER_DAY: u64 = 86_400_000_000_000;

/// One committed TimeEvidence tick: the observed instant and the
/// `TimeControl` entry that journaled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tick {
    pub observed_utc_ns: u64,
    pub entry: VId,
}

impl Tick {
    fn scalar(&self) -> Result<CanonicalScalar, KernelError> {
        let mut b = Vec::with_capacity(24);
        b.extend_from_slice(&self.observed_utc_ns.to_le_bytes());
        b.extend_from_slice(&self.entry.0.to_le_bytes());
        scalar_bytes("latest_tick", b)
    }

    pub(crate) fn from_scalar(s: Option<&CanonicalScalar>) -> Result<Option<Self>, KernelError> {
        match s {
            None => Ok(None),
            Some(CanonicalScalar::Bytes(b)) => {
                let raw = b.as_slice();
                let (Ok(ns), Ok(vid)) = (
                    <[u8; 8]>::try_from(raw.get(..8).unwrap_or_default()),
                    <[u8; 16]>::try_from(raw.get(8..).unwrap_or_default()),
                ) else {
                    return Err(KernelError::Corrupt(format!(
                        "book root latest_tick is {} bytes, not 24",
                        raw.len()
                    )));
                };
                Ok(Some(Self {
                    observed_utc_ns: u64::from_le_bytes(ns),
                    entry: VId(u128::from_le_bytes(vid)),
                }))
            }
            Some(other) => Err(KernelError::Corrupt(format!(
                "book root latest_tick: {other:?}"
            ))),
        }
    }
}

/// The sweep's position: the tick whose epoch it is and the last hold it
/// expired (plan §5.4 `SweepCursor`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub tick: VId,
    pub last_pending: VId,
}

impl Cursor {
    pub(crate) fn scalar(&self) -> Result<CanonicalScalar, KernelError> {
        let mut b = Vec::with_capacity(32);
        b.extend_from_slice(&self.tick.0.to_le_bytes());
        b.extend_from_slice(&self.last_pending.0.to_le_bytes());
        scalar_bytes("sweep_cursor", b)
    }

    pub(crate) fn from_scalar(s: Option<&CanonicalScalar>) -> Result<Option<Self>, KernelError> {
        match s {
            None => Ok(None),
            Some(CanonicalScalar::Bytes(b)) => {
                let raw = b.as_slice();
                let (Ok(tick), Ok(last)) = (
                    <[u8; 16]>::try_from(raw.get(..16).unwrap_or_default()),
                    <[u8; 16]>::try_from(raw.get(16..).unwrap_or_default()),
                ) else {
                    return Err(KernelError::Corrupt(format!(
                        "book root sweep_cursor is {} bytes, not 32",
                        raw.len()
                    )));
                };
                Ok(Some(Self {
                    tick: VId(u128::from_le_bytes(tick)),
                    last_pending: VId(u128::from_le_bytes(last)),
                }))
            }
            Some(other) => Err(KernelError::Corrupt(format!(
                "book root sweep_cursor: {other:?}"
            ))),
        }
    }
}

pub(crate) fn root_row<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<CommitSeq>,
) -> Result<Option<VertexRow>, KernelError> {
    Ok(match at {
        None => db.vertex(book_root())?,
        Some(seq) => db.vertex_at(book_root(), seq)?,
    })
}

/// The book's latest committed tick at head.
pub fn latest_tick<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
) -> Result<Option<Tick>, KernelError> {
    latest_tick_at(db, None)
}

pub(crate) fn latest_tick_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<CommitSeq>,
) -> Result<Option<Tick>, KernelError> {
    match root_row(db, at)? {
        Some(row) => Tick::from_scalar(prop(&row, property::LATEST_TICK)),
        None => Err(KernelError::Corrupt("no book root".into())),
    }
}

/// The latest committed tick at head (or at `at`) whose `TimeControl` entry
/// carries `monotonic_ok = true` (fa-psz).
pub fn latest_corroborated_tick<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<CommitSeq>,
) -> Result<Option<Tick>, KernelError> {
    let latest = match root_row(db, at)? {
        Some(row) => Tick::from_scalar(prop(&row, property::LATEST_TICK))?,
        None => return Ok(None),
    };
    let Some(latest) = latest else {
        return Ok(None);
    };
    let latest_row = match at {
        None => db.vertex(latest.entry)?,
        Some(seq) => db.vertex_at(latest.entry, seq)?,
    }
    .ok_or_else(|| KernelError::Corrupt("the latest tick's entry is missing".into()))?;
    if tick_corroborated(&latest_row, latest)? {
        return Ok(Some(latest));
    }
    if at.is_none()
        && let Ok(Some(tick)) = indexed_latest_corroborated_tick(db)
    {
        return Ok(Some(tick));
    }
    let rows = match at {
        None => crate::op_witness::vertices(db)?,
        Some(seq) => crate::op_witness::vertices_at(db, seq)?,
    };
    let mut best: Option<(CommitSeq, Tick)> = None;
    for row in rows {
        if !row.labels.contains(&label::ENTRY)
            || prop(&row, property::CLASS)
                != Some(&CanonicalScalar::Int(i64::from(EntryClass::TIME_CONTROL.0)))
        {
            continue;
        }
        let entry = decode_entry(&row)?;
        if let Some(ControlPayload::TimeTick {
            observed_utc_ns,
            monotonic_ok: true,
            ..
        }) = entry.proposal.control
        {
            let candidate = (
                row.created_at,
                Tick {
                    observed_utc_ns,
                    entry: row.vid,
                },
            );
            if best.is_none_or(|(seq, t)| (candidate.0, candidate.1.entry) > (seq, t.entry)) {
                best = Some(candidate);
            }
        }
    }
    Ok(best.map(|(_, t)| t))
}

/// The latest corroborated tick in the committed prefix strictly before `seq`
/// (falling back to the latest tick only when no corroborated tick exists yet
/// in that prefix): the anchor of a timed hold committed at `seq` (plan §5.4).
pub fn tick_before<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    seq: CommitSeq,
) -> Result<Option<Tick>, KernelError> {
    let Some(prev) = seq.0.checked_sub(1) else {
        return Ok(None);
    };
    let at = Some(CommitSeq(prev));
    if let Some(corroborated) = latest_corroborated_tick(db, at)? {
        return Ok(Some(corroborated));
    }
    match root_row(db, at)? {
        Some(row) => Tick::from_scalar(prop(&row, property::LATEST_TICK)),
        None => Ok(None),
    }
}

/// The latest tick as a point witness of `txn`, with the raw scalar (the
/// expectation of a compare-and-set).
pub(crate) fn tick_witness<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
) -> Result<(Option<CanonicalScalar>, Option<Tick>), KernelError> {
    let scalar = txn.vertex_scalar(db, book_root(), property::LATEST_TICK)?;
    let tick = Tick::from_scalar(scalar.as_ref())?;
    Ok((scalar, tick))
}

/// Whether the tick journaled in `row` (its `TimeControl` entry) was
/// corroborated by its source's monotonic clock: its TimeTick payload's
/// `monotonic_ok`. Entries are immutable, so a witness that the tick is
/// still the latest keeps this answer current.
pub(crate) fn tick_corroborated(row: &VertexRow, latest: Tick) -> Result<bool, KernelError> {
    // Only the instant recorded in the journal can inherit the tick's
    // monotonic-clock corroboration.
    match decode_entry(row)?.proposal.control {
        Some(ControlPayload::TimeTick {
            observed_utc_ns,
            monotonic_ok,
            ..
        }) => {
            if row.vid != latest.entry || observed_utc_ns != latest.observed_utc_ns {
                return Err(KernelError::Corrupt(format!(
                    "latest tick mirror ({:032x}, {} ns) disagrees with journal tick ({:032x}, {observed_utc_ns} ns)",
                    latest.entry.0, latest.observed_utc_ns, row.vid.0
                )));
            }
            Ok(monotonic_ok)
        }
        other => Err(KernelError::Corrupt(format!(
            "tick entry {:032x} carries {other:?}, not a TimeTick",
            row.vid.0
        ))),
    }
}

fn effective_monotonic_ok(
    observed_utc_ns: u64,
    requested_monotonic_ok: bool,
    prev_anchor: Option<Tick>,
) -> bool {
    if !requested_monotonic_ok {
        return false;
    }
    match prev_anchor {
        Some(prev) if observed_utc_ns > prev.observed_utc_ns => {
            observed_utc_ns.saturating_sub(prev.observed_utc_ns) <= MAX_CLOCK_SKEW_NS
        }
        _ => true,
    }
}

/// **Automatic effects take time only from a corroborated committed tick**
/// (CobaltGull 3599; WhiteCreek 3579, 3602). The expiry sweep, the
/// scheduled-reversal sweep and an `Open`'s scheduled reversals (plan §7.6
/// rule (b)) act on the book's latest tick only when its TimeTick payload
/// records that its source's monotonic clock corroborated it; otherwise the
/// sweeps refuse (FA-REF-144, or FA-REF-217 over a [`ClockGap`]) and the
/// `Open` reaches no date. It is one
/// kernel rule for every caller (the library, the daemon, a period
/// transition), not a policy one caller holds, and it claims committed-tick
/// semantics only: nothing about how an observed instant relates to true
/// UTC. (A remark under assumptions, not a guarantee: given a trusted,
/// calibrated initial UTC baseline and bounded drift, a reading that fell
/// behind its monotonic clock could not be early. The rule relies on no
/// such assumption.)
pub(crate) fn uncorroborated(tick: Tick) -> Refusal {
    Refusal::new(
        code::TICK_UNCORROBORATED,
        exit::REFUSAL,
        format!(
            "the latest TimeEvidence tick ({} ns, entry {:032x}) was not corroborated by its source's monotonic clock (monotonic_ok false); automatic effects take time only from a corroborated tick",
            tick.observed_utc_ns, tick.entry.0
        ),
        "plan §5.4, §7.1a, §7.6 (automatic effects take time only from a corroborated committed tick)",
        "run fa sweep now, which reads this host's clock twice and journals a TimeEvidence tick before it sweeps, or let a fad started with --bootstrap-system do it; a library caller that holds a clock journals a newer tick that its monotonic clock corroborates (Book::record_tick or AsyncBook::record_tick with monotonic_ok true), then reruns the sweep under it (Book::sweep or AsyncBook::sweep)",
    )
}

/// The book's clock has stopped (plan §7.1a, `fa-r8zg.56`): its latest tick
/// lies more than `max_clock_skew_ns` after its last corroborated one. Every
/// later reading is judged against that same corroborated tick, so none can
/// corroborate itself; only a person's confirmation
/// ([`SOURCE_CONFIRMED_CLOCK`]) ends the gap. A tick is never taken as proof
/// that a long time passed, because a wrong clock looks the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockGap {
    /// The last corroborated tick.
    pub corroborated: Tick,
    /// The latest tick. It is uncorroborated.
    pub latest: Tick,
}

impl ClockGap {
    /// The gap between a book's last corroborated tick and its latest one,
    /// if it is longer than one reading may bridge.
    #[must_use]
    pub fn between(corroborated: Option<Tick>, latest: Option<Tick>) -> Option<Self> {
        let (corroborated, latest) = corroborated.zip(latest)?;
        (latest
            .observed_utc_ns
            .saturating_sub(corroborated.observed_utc_ns)
            > MAX_CLOCK_SKEW_NS)
            .then_some(Self {
                corroborated,
                latest,
            })
    }

    /// Its length in whole days.
    #[must_use]
    pub const fn days(&self) -> u64 {
        (self.latest.observed_utc_ns - self.corroborated.observed_utc_ns) / NS_PER_DAY
    }

    /// Whether a reading at `observed_utc_ns` ends the gap once a person
    /// confirms it: it follows the latest tick by no more than the limit.
    #[must_use]
    pub fn ends_at(&self, observed_utc_ns: u64) -> bool {
        observed_utc_ns
            .checked_sub(self.latest.observed_utc_ns)
            .is_some_and(|step| (1..=MAX_CLOCK_SKEW_NS).contains(&step))
    }

    /// The refusal of an effect that needs the book's time.
    #[must_use]
    pub fn refusal(&self) -> Refusal {
        let latest = fa_time::UtcInstant::from_unix_ns(self.latest.observed_utc_ns);
        Refusal::new(
            code::CLOCK_GAP,
            exit::REFUSAL,
            format!(
                "the book's clock was last confirmed at {}; its latest reading, {latest}, is {} days later, and a reading confirms itself over at most {} days, so nothing runs on it",
                fa_time::UtcInstant::from_unix_ns(self.corroborated.observed_utc_ns),
                self.days(),
                MAX_CLOCK_SKEW_NS / NS_PER_DAY,
            ),
            "plan §7.1a (a clock gap longer than max_clock_skew_ns ends only when a person confirms it)",
            format!(
                "if {latest} is right, a person runs fa schedule confirm-clock --reason <why>, then fa sweep now; if it is wrong, correct this host's clock and run fa sweep now"
            ),
        )
        .at("entry", format!("{:032x}", self.latest.entry.0))
    }
}

/// Where the book's clock has stopped at head (or at `at`), if it has.
pub fn clock_gap<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<CommitSeq>,
) -> Result<Option<ClockGap>, KernelError> {
    Ok(ClockGap::between(
        latest_corroborated_tick(db, at)?,
        latest_tick_at(db, at)?,
    ))
}

/// Why no automatic effect may take its time from `tick`, which is not
/// corroborated: the clock gap it stands behind, or its own reading.
pub(crate) fn no_corroborated_time<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<CommitSeq>,
    tick: Tick,
) -> Result<Refusal, KernelError> {
    Ok(match clock_gap(db, at)? {
        Some(gap) if gap.latest == tick => gap.refusal(),
        _ => uncorroborated(tick),
    })
}

/// A confirmation that ends no gap records nothing.
fn no_gap_to_confirm(gap: Option<ClockGap>, observed_utc_ns: u64) -> Refusal {
    Refusal::new(
        code::NO_CLOCK_GAP,
        exit::REFUSAL,
        match gap {
            None => "the book's clock has no gap to confirm".to_string(),
            Some(gap) => format!(
                "this host's clock reads {}, which does not follow the book's latest reading, {}, by at most {} days",
                fa_time::UtcInstant::from_unix_ns(observed_utc_ns),
                fa_time::UtcInstant::from_unix_ns(gap.latest.observed_utc_ns),
                MAX_CLOCK_SKEW_NS / NS_PER_DAY,
            ),
        },
        "plan §7.1a (a person confirms the reading that revealed the gap, with a second one)",
        "run fa sweep now, which records this host's clock; confirm only if it then refuses with FA-REF-217",
    )
}

/// The automatic-effects rule for `tick`, the book's latest at head: a
/// sweep's transaction then witnesses that it is still the latest.
pub(crate) fn corroborated_at_head<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    tick: Tick,
) -> Outcome<()> {
    let row = db
        .vertex(tick.entry)?
        .ok_or_else(|| KernelError::Corrupt("the latest tick's entry is missing".into()))?;
    if tick_corroborated(&row, tick)? {
        Ok(Ok(()))
    } else {
        Ok(Err(no_corroborated_time(db, None, tick)?))
    }
}

/// The deadline of a timed hold committed at `seq`: its anchor tick (the
/// latest tick strictly before `seq`) plus `timeout_ns`. The kernel admits
/// a timed hold only with an anchor and a representable deadline, so either
/// failing here is corruption.
pub fn deadline<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    seq: CommitSeq,
    timeout_ns: u64,
) -> Result<u64, KernelError> {
    let anchor = tick_before(db, seq)?.ok_or_else(|| {
        KernelError::Corrupt(format!(
            "a timed hold committed at {} has no preceding tick",
            seq.0
        ))
    })?;
    anchor
        .observed_utc_ns
        .checked_add(timeout_ns)
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "a timed hold committed at {} has a deadline beyond u64",
                seq.0
            ))
        })
}

/// The UTC civil day of an instant: the positional date a book-scoped
/// control carries (its period law is its authority row, not a date).
pub(crate) fn utc_day(ns: u64) -> Result<DateDay, KernelError> {
    i32::try_from(ns / NS_PER_DAY)
        .map(DateDay)
        .map_err(|_| KernelError::Corrupt("tick day beyond i32".into()))
}

pub(crate) fn decode_entry(row: &VertexRow) -> Result<Entry, KernelError> {
    match prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => Ok(Entry::decode(b.as_slice())?),
        other => Err(KernelError::Corrupt(format!(
            "entry _fa_payload: {other:?}"
        ))),
    }
}

/// One hold the latest tick has made due and no resolution has resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueHold {
    pub hold: EntryRef,
    pub recorded_at: CommitSeq,
    pub deadline_ns: u64,
}

/// Witness of the substrate reads performed during a sweep discovery or
/// batch cycle (plan §5.4, §7.6, FA-CFG-02).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReadWitness {
    /// Whether a servable `SweepIndex` root was used.
    pub used_index: bool,
    /// Number of `SweepIndex` page vertices read.
    pub pages_read: usize,
    /// Number of due candidate holds/schedules inspected from read pages.
    pub candidates_read: usize,
    /// Total substrate vertex / property point reads plus any full-scan rows.
    pub substrate_rows_read: usize,
    /// Number of delta batches after the index cursor examined.
    pub delta_batches_read: usize,
    /// Number of unrelated (non-Pending/Resolution/TimeControl/Reversal)
    /// `Entry` payloads decoded.
    pub unrelated_entries_decoded: usize,
}

/// One unresolved timed hold stored in a `SweepIndex` hold page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedHold {
    pub hold: EntryRef,
    pub recorded_at: CommitSeq,
    pub deadline_ns: u64,
}

/// Metadata for one page of the disposable `SweepIndex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepIndexPageMeta {
    pub page: u32,
    pub min_key: i128,
    pub max_key: i128,
    pub count: u32,
    pub digest: [u8; 32],
}

/// Disposable root state of the paged `SweepIndex` (FA-CFG-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepIndexState {
    pub book_id: Id128,
    pub through: CommitSeq,
    pub latest_corroborated_tick: Option<(CommitSeq, Tick)>,
    pub hold_pages: Vec<SweepIndexPageMeta>,
    pub schedule_pages: Vec<SweepIndexPageMeta>,
}

/// Outcome of one index advance. `rebuilt` includes initial construction;
/// it is an observation of this call, not persisted cache authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepIndexAdvance {
    pub state: SweepIndexState,
    pub rebuilt: bool,
}

impl SweepIndexAdvance {
    fn reconstructed(state: SweepIndexState) -> Self {
        Self {
            state,
            rebuilt: true,
        }
    }
}

/// Result of refolding and verifying the disposable `SweepIndex` against
/// the authoritative journal (FA-CFG-02).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepIndexVerification {
    pub index_present: bool,
    pub through: Option<CommitSeq>,
    pub holds_checked: usize,
    pub schedules_checked: usize,
    pub pages_checked: usize,
    pub drift: Vec<String>,
}

impl SweepIndexVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
    }
}

/// Every unresolved timed hold that `at` (the latest tick when `None`) has
/// made due, in the holds' commit order — the backlog `fa triage` reports
/// as `due` (plan §5.4, FA-CFG-02). Uses the paged `SweepIndex` plus any
/// committed delta tail when available, falling back to a snapshot scan
/// when no servable index is present; the sweep re-reads each candidate as
/// a point witness inside its transaction.
pub fn due_holds<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<Tick>,
) -> Result<Vec<DueHold>, KernelError> {
    Ok(due_holds_with_witness(db, at)?.0)
}

/// [`due_holds`] together with a [`SweepReadWitness`] recording the
/// substrate reads performed during candidate discovery (FA-CFG-02).
pub fn due_holds_with_witness<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Option<Tick>,
) -> Result<(Vec<DueHold>, SweepReadWitness), KernelError> {
    let mut witness = SweepReadWitness::default();
    let at = match at {
        Some(t) => Some(t),
        None => {
            witness.substrate_rows_read += 1;
            latest_tick(db)?
        }
    };
    let Some(at) = at else {
        return Ok((Vec::new(), witness));
    };
    if let Ok(Some((due, indexed_witness))) = indexed_due_holds(db, at) {
        witness.used_index = true;
        witness.pages_read += indexed_witness.pages_read;
        witness.candidates_read += indexed_witness.candidates_read;
        witness.substrate_rows_read += indexed_witness.substrate_rows_read;
        witness.delta_batches_read += indexed_witness.delta_batches_read;
        witness.unrelated_entries_decoded += indexed_witness.unrelated_entries_decoded;
        return Ok((due, witness));
    }
    let known_at = db.frontier()?;
    let rows = crate::op_witness::vertices_at(db, known_at)?;
    witness.substrate_rows_read += rows.len();
    let mut due = Vec::new();
    for row in rows {
        if !row.labels.contains(&label::ENTRY)
            || prop(&row, property::CLASS)
                != Some(&CanonicalScalar::Int(i64::from(EntryClass::PENDING.0)))
        {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, known_at)?;
        let Some(Pending {
            timeout_ns: Some(timeout),
            ..
        }) = entry.proposal.pending
        else {
            continue;
        };
        witness.candidates_read += 1;
        witness.substrate_rows_read += 1;
        if db.vertex(resolution_vid(row.vid))?.is_some() {
            continue;
        }
        let deadline_ns = deadline(db, row.created_at, timeout)?;
        if at.observed_utc_ns >= deadline_ns {
            due.push(DueHold {
                hold: entry.entry_ref(row.vid),
                recorded_at: row.created_at,
                deadline_ns,
            });
        }
    }
    due.sort_by_key(|d| (d.recorded_at, d.hold.vid));
    Ok((due, witness))
}

/// One TimeEvidence observation to journal (plan §7.1a). The kernel reads
/// no clock: `observed_utc_ns` is the caller's observation under its time
/// capability.
#[derive(Clone, Debug)]
pub struct TickRequest {
    pub observed_utc_ns: u64,
    /// `TimeEvidence.source`; the kernel admits [`SOURCE_DAEMON_CLOCK`],
    /// [`SOURCE_COMMAND_CLOCK`] and, from a person who closes a
    /// [`ClockGap`], [`SOURCE_CONFIRMED_CLOCK`].
    pub source: u8,
    pub monotonic_ok: bool,
    pub principal_ref: VId,
    pub capability: Capability,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticked {
    pub tick: Tick,
    pub entry_ref: EntryRef,
    pub recorded_at: CommitSeq,
    /// The same tick request was already recorded: nothing was written.
    pub already_recorded: bool,
}

/// The `TimeControl` proposal journaling `req`.
#[must_use]
pub fn tick_proposal(book: &BookContext, req: &TickRequest) -> EntryPayload {
    EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::TIME_CONTROL,
        // The UTC day of the observation; the date is positional in v1 and
        // a book-scoped control carries no effective day (plan §7.1).
        effective_date: DateDay(
            i32::try_from(req.observed_utc_ns / NS_PER_DAY).unwrap_or(i32::MAX),
        ),
        document_date: None,
        description: req.description.clone(),
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::TimeTick {
            observed_utc_ns: req.observed_utc_ns,
            source: req.source,
            monotonic_ok: req.monotonic_ok,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: req.idempotency_key.clone(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::TIME_TICK,
            spec_body_digest: fgdb_crypto::hash(&req.observed_utc_ns.to_le_bytes()).0,
        },
        principal_ref: req.principal_ref,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

pub(crate) fn conflict(what: &str, detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::CONFLICT,
        exit::CONFLICT,
        format!("a concurrent commit invalidated {what}: {detail}"),
        "FG-LAW-FCW-01 (first committer wins)",
        "re-read and retry",
    )
}

/// Journal one tick: a `TimeControl` entry and a compare-and-set moving the
/// book root's `latest_tick` from the value this transaction witnessed.
/// Refused before any read: a source this slice does not admit, a malformed
/// proposal, a capability that is not the preparer's, lacks the `time-tick`
/// row's op (`witness`), or has expired. Then the identity (the same request
/// again is its recorded outcome), then the order: `observed_utc_ns` must
/// strictly exceed the book's latest corroborated tick (or the latest
/// uncorroborated tick when recording another uncorroborated tick with no
/// corroborated tick yet, FA-REF-094). An observation jumping beyond the
/// previous anchor by more than `max_clock_skew_ns` is recorded with
/// `monotonic_ok = false` (fa-psz). A [`SOURCE_CONFIRMED_CLOCK`] tick is the
/// exception a person makes: it is admitted only where a [`ClockGap`] stands
/// and only when it follows the gap's latest tick within the same limit
/// (FA-REF-218), and it becomes the new corroborated baseline (fa-r8zg.56).
pub async fn record_tick<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: TickRequest,
) -> Outcome<Ticked> {
    if !matches!(
        req.source,
        SOURCE_DAEMON_CLOCK | SOURCE_COMMAND_CLOCK | SOURCE_CONFIRMED_CLOCK
    ) {
        return Ok(Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!(
                "tick source {} is registered but the kernel admits only DaemonClock (0), CommandClock (3) and ConfirmedClock (4)",
                req.source
            ),
            "plan §7.1a (TimeEvidence sources), Appendix H R-HLC",
            "journal the daemon's or the command's own clock observation; AuthorityDocument and SubstrateMarker ticks land with their evidence rules",
        )));
    }
    let confirmed = req.source == SOURCE_CONFIRMED_CLOCK;
    if confirmed
        && (req.capability.profile() != Profile::Human
            || req.capability.operator_kind() != fa_policy::OperatorKind::Human)
    {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!(
                "only a person confirms a clock gap; this request runs under a {} capability operated by a {}",
                req.capability.profile().name(),
                req.capability.operator_kind().name(),
            ),
            "plan §7.1a (a clock gap longer than max_clock_skew_ns ends only when a person confirms it)",
            "ask a person who holds witness to run fa schedule confirm-clock --reason <why>",
        )));
    }
    let initial_proposal = tick_proposal(book, &req);
    if let Err(e) = initial_proposal.validate() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            e.to_string(),
            "Appendix A fa:entry:v1",
            "fix the named field and resubmit",
        )));
    }
    let steward = policy::steward()?;
    let key = fa_policy::sod::control_key("TimeControl", None, "Tick");
    let Some(op) = steward.preparer_op(&key) else {
        return Err(KernelError::Corrupt(
            "sod_policy.toml has no time-tick rule".into(),
        ));
    };
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: req.principal_ref,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        fa_model::EntryClass::TIME_CONTROL,
    ) {
        return Ok(Err(policy::refusal(&d)));
    }
    if let Err(d) = fa_policy::current(&req.capability, db.frontier()?) {
        return Ok(Err(policy::refusal(&d)));
    }
    if let Err(refusal) = policy::capability_admitted(db, book, &req.capability)? {
        return Ok(Err(refusal));
    }
    // Reopened books may need their retained native history hydrated to
    // authenticate recovered outcome coverage. Admission precedes that read.
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // Not revoked (plan §14.2): the first read, before the identity.
    if let Err(r) = policy::capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let evid = entry_vid(
        book.book_id,
        &req.principal_ref.0.to_le_bytes(),
        &req.idempotency_key,
    );
    // TimeEvidence shares the same scoped key as postings and atomic batches.
    // A target-derived reversal/resolution or an outer batch can reserve this
    // key without creating the ordinary Entry identity checked below.
    if let Err(refusal) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        req.principal_ref,
        &req.idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        return recorded_tick(db, &row, &req, book);
    }
    // An exact legacy retry above remains readable. A new tick must prove
    // that an old target-derived posting did not already consume its key.
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&initial_proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let (witnessed, latest) = tick_witness(&txn, db)?;
    // Derive the corroborated baseline from the transaction's own snapshot
    // (`txn.basis()`) so a concurrent corroborated tick cannot slip between
    // an earlier pre-transaction read and the witnessed `LATEST_TICK` CAS.
    let prev_corroborated = match latest {
        None => None,
        Some(_) => latest_corroborated_tick(db, Some(txn.basis()))?,
    };
    if let Some(corr) = prev_corroborated
        && Some(corr) != latest
    {
        let _ = txn.vertex(db, corr.entry)?;
    }
    let mut effective_req = req.clone();
    if confirmed {
        let gap = ClockGap::between(prev_corroborated, latest);
        if !gap.is_some_and(|gap| gap.ends_at(req.observed_utc_ns)) {
            txn.abort();
            return Ok(Err(no_gap_to_confirm(gap, req.observed_utc_ns)));
        }
    } else {
        effective_req.monotonic_ok = effective_monotonic_ok(
            effective_req.observed_utc_ns,
            effective_req.monotonic_ok,
            prev_corroborated.or(latest),
        );
    }
    let baseline = prev_corroborated.or(if effective_req.monotonic_ok {
        None
    } else {
        latest
    });
    if let Some(prev) = baseline
        && effective_req.observed_utc_ns <= prev.observed_utc_ns
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::TICK_ORDER,
            exit::REFUSAL,
            format!(
                "this clock reading, {}, is not later than the book's latest clock record, {}",
                fa_time::UtcInstant::from_unix_ns(effective_req.observed_utc_ns),
                fa_time::UtcInstant::from_unix_ns(prev.observed_utc_ns),
            ),
            "plan §7.1a (ticks are strictly increasing; a rollback is refused)",
            "compare this host's clock with the real date and correct it if it is wrong; if it is right, the book once recorded a time ahead of it, and until that time passes fa sweep now --no-tick sweeps under the book's latest clock record",
        )
        .at("clock_record", format!("{:032x}", prev.entry.0))));
    }
    let proposal = tick_proposal(book, &effective_req);
    let proposal_digest = proposal.proposal_digest()?;
    let epoch = policy::epoch_witness(&txn, db)?;
    let preparer = Party::for_capability(req.principal_ref, &req.capability);
    if let Err(r) = policy::authorize_approvals(
        &txn,
        db,
        book,
        &[],
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let tick = Tick {
        observed_utc_ns: req.observed_utc_ns,
        entry: evid,
    };
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.compare_and_set_vertex_property(
        book_root(),
        property::LATEST_TICK,
        witnessed,
        tick.scalar()?,
        WriteMismatchPolicy::AbortWrite,
    );
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(Ticked {
            tick,
            entry_ref: entry.entry_ref(evid),
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(conflict("this tick's witness", detail)))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(conflict("this tick", "the latest tick moved")))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(evid)? {
            Some(row) => recorded_tick(db, &row, &req, book),
            None if db
                .vertex(crate::outcome::entry_outcome_vid(&initial_proposal))?
                .is_some() =>
            {
                Ok(Err(crate::outcome::key_conflict()))
            }
            None => Err(KernelError::Corrupt(
                "identity spent but no live row".into(),
            )),
        },
        Err(e) => Err(e.into()),
    }
}

/// The recorded outcome of the tick at `row`, or a conflict.
fn recorded_tick<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    req: &TickRequest,
    book: &BookContext,
) -> Outcome<Ticked> {
    if !crate::entry_storage::has_class_mirror(row, EntryClass::TIME_CONTROL) {
        return Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "idempotency key reused with different content; the recorded entry is {:032x}",
                row.vid.0
            ),
            "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
            format!(
                "resubmit the identical intent to get the recorded outcome (`fa entry show {:032x}` shows it), or use a new idempotency key for new content",
                row.vid.0
            ),
        ).at("entry", format!("{:032x}", row.vid.0))));
    }
    let mut adjusted = req.clone();
    if req.source != SOURCE_CONFIRMED_CLOCK {
        let prev_anchor = tick_before(db, row.created_at)?;
        adjusted.monotonic_ok =
            effective_monotonic_ok(req.observed_utc_ns, req.monotonic_ok, prev_anchor);
    }
    let proposal = tick_proposal(book, &adjusted);
    let stored = decode_entry(row)?;
    match recorded_or_conflict(row, &stored, &proposal, &book.seal_key, Identity::Key)? {
        Err(r) => Ok(Err(r)),
        Ok(posted) => {
            if !crate::outcome::verify_control_recorded(db, row, &stored)? {
                return Ok(Err(crate::outcome::key_conflict()));
            }
            let Some(ControlPayload::TimeTick {
                observed_utc_ns, ..
            }) = stored.proposal.control
            else {
                return Err(KernelError::Corrupt(format!(
                    "entry {:032x} matched a tick request but is not a tick",
                    row.vid.0
                )));
            };
            let Posted::AlreadyRecorded {
                entry_ref,
                recorded_at,
            } = posted
            else {
                return Err(KernelError::Corrupt("recorded outcome expected".into()));
            };
            Ok(Ok(Ticked {
                tick: Tick {
                    observed_utc_ns,
                    entry: row.vid,
                },
                entry_ref,
                recorded_at,
                already_recorded: true,
            }))
        }
    }
}

/// How a sweep seals each description it writes (the kernel holds no
/// entropy). `Send`, so a sweep's future is too: the daemon's scheduler
/// awaits it as a task of its own runtime, or of the lab's (bead fa-ffo).
pub type Describe<'a> = dyn FnMut(&str) -> Result<Erasable<String>, KernelError> + Send + 'a;

/// One sweep transaction's request. The sweep is the book's intrinsic actor:
/// its capability is a `System`-profile capability holding the
/// `expiry-sweep` row's op (`post`).
#[derive(Clone, Debug)]
pub struct SweepRequest {
    pub principal_ref: VId,
    pub capability: Capability,
    /// Holds expired per transaction, `1..=max_batch_entries`.
    pub max_batch: usize,
}

/// One committed sweep batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepBatch {
    /// The tick whose evidence the batch ran under.
    pub tick: Tick,
    /// `(hold, its Expires resolution)`, in the holds' commit order.
    pub expired: Vec<(EntryRef, EntryRef)>,
    /// The batch's `SweepControl` entry.
    pub cursor_entry: EntryRef,
    pub recorded_at: CommitSeq,
    /// Holds due under this tick that the batch bound left for the next
    /// batch: still pending in every register until a batch expires them.
    pub remaining_due: usize,
}

/// The `Resolution(Expires)` of `hold` under `tick` (plan §5.4): no legs,
/// `ReservationRelease`, dated in the hold's own period.
fn expires_proposal(
    book: &BookContext,
    principal: VId,
    hold: &Entry,
    hold_vid: VId,
    tick: Tick,
    tick_digest: [u8; 32],
    description: Erasable<String>,
) -> EntryPayload {
    EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::RESOLUTION,
        effective_date: hold.proposal.effective_date,
        document_date: None,
        description,
        effective_period: hold.proposal.effective_period.clone(),
        legs: Vec::new(),
        control: Some(ControlPayload::ReservationRelease),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: format!("expires:{:032x}", hold_vid.0).into_bytes(),
        origin: EntryOrigin::Sweep {
            sweep_kind: SWEEP_EXPIRY,
            tick_evidence_oid: Oid(tick_digest),
        },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: Some(Pending {
            timeout_ns: None,
            resolution_of: Some(hold.entry_ref(hold_vid)),
            disposition: Some(Disposition::Expires {
                at_tick: tick.observed_utc_ns,
            }),
        }),
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

/// The `SweepControl` proposal recording a batch's progress.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cursor_proposal(
    book: &BookContext,
    principal: VId,
    sweep_kind: u8,
    cursor: Cursor,
    cursor_vid: VId,
    tick: Tick,
    tick_digest: [u8; 32],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::SWEEP_CONTROL,
        effective_date: utc_day(tick.observed_utc_ns)?,
        document_date: None,
        description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::SweepCursor {
            sweep_kind,
            last_pending_vid: cursor.last_pending,
            tick_ref: cursor.tick,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: format!("sweep:{:032x}", cursor_vid.0).into_bytes(),
        origin: EntryOrigin::Sweep {
            sweep_kind,
            tick_evidence_oid: Oid(tick_digest),
        },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })
}

/// Period law for one `Resolution(Expires)` (plan §5.4): the registered
/// `Resolution(Expires)` row of the hold's period state decides — never an
/// assumption in the sweep. A refusing (or `with:` an op the sweep lacks)
/// row refuses the batch.
fn expires_admissible(
    matrix: &Admissibility,
    state: fa_time::PeriodState,
    period: &str,
    capability: &Capability,
) -> Result<(), Refusal> {
    let cell = format!("admissibility.toml (Resolution(Expires), {})", state.name());
    match matrix.decide_expires(state) {
        Some(Decision::Admit) => Ok(()),
        Some(Decision::With { op, .. })
            if Op::from_name(op).is_some_and(|o| capability.holds(o)) =>
        {
            Ok(())
        }
        Some(Decision::With { op, .. }) => Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!(
                "Resolution(Expires) in a {} period requires capability op `{op}`",
                state.name()
            ),
            cell,
            format!("grant the sweep's System capability `{op}`"),
        )),
        Some(Decision::Refuse) | None => Err(Refusal::new(
            code::PERIOD_LAW,
            exit::SAFETY,
            format!(
                "Resolution(Expires) is not admissible in period `{period}` ({})",
                state.name()
            ),
            cell,
            "release the hold with Resolution(Voids) where admissible; a hold's period is never Future, so `fa verify` names any corruption",
        )),
    }
}

/// A limit cell a batch moves: the witnessed state and the running state
/// after every hold released so far (one generation per entry).
pub(crate) struct CellRun {
    pub(crate) before: LimitCell,
    pub(crate) after: LimitCell,
}

/// Release `hold`'s full original legs from its own period's reservation
/// cells (plan §5.4), folding into `cells` so several holds of one batch on
/// one cell compose; every read is a point witness of `txn`.
fn release_hold<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    accounts: &mut BTreeMap<VId, AccountRow>,
    cells: &mut BTreeMap<VId, CellRun>,
    hold: &EntryPayload,
    hold_period: &str,
) -> Result<(), KernelError> {
    let mut moves: BTreeMap<VId, (VId, Option<String>, Movement)> = BTreeMap::new();
    for leg in &hold.legs {
        let account = match accounts.entry(leg.account_ref) {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => {
                let row = txn.vertex(db, leg.account_ref)?.ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "the hold's account {:032x} is missing",
                        leg.account_ref.0
                    ))
                })?;
                v.insert(AccountRow::decode(&row)?)
            }
        };
        let Some(limit) = account.limit else {
            continue;
        };
        let cell_period = match limit.scope {
            LimitScope::Lifetime => None,
            LimitScope::Period => Some(hold_period.to_string()),
        };
        let cvid = limit::cell_vid(account.vid, cell_period.as_deref());
        moves
            .entry(cvid)
            .or_insert_with(|| (account.vid, cell_period, Movement::default()))
            .2
            .release(leg.side, leg.amount.mantissa)?;
    }
    for (cvid, (account_vid, cell_period, m)) in moves {
        let account = accounts
            .get(&account_vid)
            .ok_or_else(|| KernelError::Corrupt("released account row".into()))?;
        let limit = account
            .limit
            .ok_or_else(|| KernelError::Corrupt("released account has no limit".into()))?;
        let run = match cells.entry(cvid) {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => {
                let row = txn
                    .vertex(db, cvid)?
                    .filter(|r| r.labels.contains(&label::LIMIT_CELL))
                    .ok_or_else(|| {
                        KernelError::Corrupt(format!(
                            "limited account `{}` has no limit cell; `fa verify availability` names it",
                            account.code
                        ))
                    })?;
                let before = LimitCell::decode_bound(&row, account_vid, cell_period.as_deref())?;
                v.insert(CellRun {
                    before,
                    after: before,
                })
            }
        };
        let normal = if account.normal_balance == 0 {
            Side::Debit
        } else {
            Side::Credit
        };
        // A pure release never breaches: it lowers a reservation and moves
        // nothing posted. A breach here is corruption.
        match limit::apply(&run.after, normal, &limit, &m)? {
            Ok(next) => run.after = next,
            Err(b) => {
                return Err(KernelError::Corrupt(format!(
                    "releasing a hold breached account `{}`: {b:?}",
                    account.code
                )));
            }
        }
    }
    Ok(())
}

/// Admission of one sweep transaction, decided before any read (plan §5.4,
/// §7.6): the batch bound, the System profile (the sweep is the book's
/// intrinsic actor), the authority row's preparer op and `post`, and the
/// capability current at the admission point.
pub(crate) fn admit_sweep<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    req: &SweepRequest,
    key: &fa_registry::sod_policy::SodKey,
) -> Outcome<()> {
    admit_sweep_for_keys(db, book, req, std::slice::from_ref(key))
}

fn admit_sweep_for_keys<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    req: &SweepRequest,
    keys: &[fa_registry::sod_policy::SodKey],
) -> Outcome<()> {
    if req.max_batch == 0 || req.max_batch > MAX_BATCH_ENTRIES {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "a sweep batch processes 1..={MAX_BATCH_ENTRIES} entries, not {}",
                req.max_batch
            ),
            "registries/limits.toml max_batch_entries (plan §5.4)",
            format!("choose a batch size between 1 and {MAX_BATCH_ENTRIES}"),
        )));
    }
    let system = crate::rows::system_principal(book.book_id);
    if req.capability.profile() != Profile::System || req.principal_ref != system {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!(
                "the sweep runs as the book's System principal {:032x}; this request is principal {:032x} under a {} capability",
                system.0,
                req.principal_ref.0,
                req.capability.profile().name()
            ),
            "plan §5.4 (the sweep runs as the System principal), sod_policy.toml expiry-sweep / reversal-sweep",
            "run the sweep from the daemon (its System capability); a person releases a hold with Resolution(Voids) or reverses an entry by hand",
        )));
    }
    let admit_op = |op| {
        fa_policy::admit(
            &req.capability,
            &Intent {
                principal: req.principal_ref,
                trunk: true,
                op,
                book: book.book_id,
                legs: &[],
            },
        )
    };
    let steward = policy::steward()?;
    for key in keys {
        let Some(op) = steward.preparer_op(key) else {
            return Err(KernelError::Corrupt(format!(
                "sod_policy.toml has no rule for {key:?}"
            )));
        };
        if let Err(d) = admit_op(op) {
            return Ok(Err(policy::refusal(&d)));
        }
    }
    if let Err(d) = admit_op(Op::Post) {
        return Ok(Err(policy::refusal(&d)));
    }
    if let Err(d) = fa_policy::current(&req.capability, db.frontier()?) {
        return Ok(Err(policy::refusal(&d)));
    }
    // Not revoked, before the candidate scan reads the head; each batch
    // re-reads it as the first witness of its transaction.
    policy::capability_admitted(db, book, &req.capability)
}

/// Admit every family covered by the paged index before an indexed sweep
/// reads or advances it. True means the latest tick can drive automatic work.
pub fn preflight_indexed_sweep<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
) -> Outcome<bool> {
    let keys = ["Expire", "Reverse", "Recurring"]
        .map(|action| fa_policy::sod::control_key("SweepControl", None, action));
    ctx.query().with_restriction(|| {
        if let Err(r) = admit_sweep_for_keys(db, book, req, &keys)? {
            return Ok(Err(r));
        }
        let Some(tick) = latest_tick(db)? else {
            return Ok(Ok(false));
        };
        Ok(corroborated_at_head(db, tick)?.map(|()| true))
    })
}

/// Expire up to `req.max_batch` due holds in one transaction (plan §5.4).
/// `Ok(None)`: no tick yet, or nothing due after the cursor — nothing is
/// written. `describe` seals each new entry's description (the kernel holds
/// no entropy); when it fails, the open transaction is aborted and its
/// error returned — nothing is committed, the cursor does not move, and a
/// rerun sweeps the same holds. Refusals: a batch bound outside `1..=max_batch_entries`, a
/// capability that is not the `System` principal's or lacks `post`, an
/// expired capability, a latest tick its source's monotonic clock did not
/// corroborate (FA-REF-144, or FA-REF-217 over a [`ClockGap`];
/// [`corroborated_at_head`]), or a conflict (a hold
/// resolved concurrently — its identity was taken — or a witness moved):
/// rerun the sweep.
pub async fn sweep_batch<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    describe: &mut Describe<'_>,
) -> Outcome<Option<SweepBatch>> {
    sweep_batch_with_crash(db, ctx, book, req, describe, None).await
}

/// [`sweep_batch`] through the substrate's production crash-point seam
/// (`WriteTxn::commit_with_crash`), for the lab campaign that crashes an
/// expiry batch's one publication at each registered point and checks the
/// book after reopening (fa-0fl). `None` is `sweep_batch`: both run this one
/// path.
#[doc(hidden)]
pub async fn sweep_batch_with_crash<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    describe: &mut Describe<'_>,
    crash_at: Option<fgdb::CrashPoint>,
) -> Outcome<Option<SweepBatch>> {
    match sweep_batch_with_crash_and_witness(db, ctx, book, req, describe, crash_at).await? {
        Ok((batch, _)) => Ok(Ok(batch)),
        Err(r) => Ok(Err(r)),
    }
}

/// [`sweep_batch`] together with a [`SweepReadWitness`] recording the
/// substrate reads performed during candidate discovery and witness
/// validation (FA-CFG-02).
pub async fn sweep_batch_with_witness<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    describe: &mut Describe<'_>,
) -> Outcome<(Option<SweepBatch>, SweepReadWitness)> {
    sweep_batch_with_crash_and_witness(db, ctx, book, req, describe, None).await
}

/// The same admitted expiry batch and actual read witness, retaining the
/// substrate crash seam for callers that exercise publication recovery.
pub async fn sweep_batch_with_crash_and_witness<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    describe: &mut Describe<'_>,
    crash_at: Option<fgdb::CrashPoint>,
) -> Outcome<(Option<SweepBatch>, SweepReadWitness)> {
    let mut witness = SweepReadWitness::default();
    let sweep_key = fa_policy::sod::control_key("SweepControl", None, "Expire");
    if let Err(r) = admit_sweep(db, book, req, &sweep_key)? {
        return Ok(Err(r));
    }
    witness.substrate_rows_read += 1;

    // The candidates, from the head snapshot this single-writer handle is
    // about to open its transaction on; each is re-read as a witness below.
    witness.substrate_rows_read += 1;
    let Some(tick) = latest_tick(db)? else {
        return Ok(Ok((None, witness)));
    };
    // Automatic effects take time only from a corroborated committed tick;
    // the transaction below witnesses that this tick is still the latest.
    witness.substrate_rows_read += 1;
    if let Err(r) = corroborated_at_head(db, tick)? {
        return Ok(Err(r));
    }
    witness.substrate_rows_read += 1;
    let root = root_row(db, None)?.ok_or_else(|| KernelError::Corrupt("no book root".into()))?;
    let cursor = Cursor::from_scalar(prop(&root, property::SWEEP_CURSOR))?;
    let (mut due, due_witness) = due_holds_with_witness(db, Some(tick))?;
    witness.used_index = due_witness.used_index;
    witness.pages_read += due_witness.pages_read;
    witness.candidates_read += due_witness.candidates_read;
    witness.substrate_rows_read += due_witness.substrate_rows_read;
    witness.delta_batches_read += due_witness.delta_batches_read;
    witness.unrelated_entries_decoded += due_witness.unrelated_entries_decoded;
    if let Some(c) = cursor
        && c.tick == tick.entry
    {
        witness.substrate_rows_read += 1;
        let last = db.vertex(c.last_pending)?.ok_or_else(|| {
            KernelError::Corrupt(format!(
                "the sweep cursor names hold {:032x}, which is missing",
                c.last_pending.0
            ))
        })?;
        let at = (last.created_at, c.last_pending);
        due.retain(|d| (d.recorded_at, d.hold.vid) > at);
    }
    if due.is_empty() {
        return Ok(Ok((None, witness)));
    }
    let take = due.len().min(req.max_batch);
    let mut remaining_due = due.len() - take;
    due.truncate(take);

    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    witness.substrate_rows_read += 1;
    if let Err(r) = policy::capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    witness.substrate_rows_read += 1;
    let (_, witnessed_tick) = tick_witness(&txn, db)?;
    if witnessed_tick != Some(tick) {
        txn.abort();
        return Ok(Err(conflict("the sweep's tick", "a tick committed")));
    }
    witness.substrate_rows_read += 1;
    let witnessed_cursor = txn.vertex_scalar(db, book_root(), property::SWEEP_CURSOR)?;
    witness.substrate_rows_read += 1;
    let epoch = policy::epoch_witness(&txn, db)?;
    witness.substrate_rows_read += 1;
    let tick_row = txn
        .vertex(db, tick.entry)?
        .ok_or_else(|| KernelError::Corrupt("the latest tick's entry is missing".into()))?;
    let tick_digest = decode_entry(&tick_row)?.entry_digest;
    let matrix =
        Admissibility::shared_embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let preparer = Party::for_capability(req.principal_ref, &req.capability);

    let mut accounts: BTreeMap<VId, AccountRow> = BTreeMap::new();
    let mut cells: BTreeMap<VId, CellRun> = BTreeMap::new();
    let mut entries = WriteBatch::new(relation::IN_PERIOD);
    let mut resolves = WriteBatch::new(relation::RESOLVES);
    let mut tracker = crate::batch::TemplateByteTracker::default();
    let mut expired = Vec::with_capacity(due.len());
    for d in &due {
        let hold_vid = d.hold.vid;
        witness.substrate_rows_read += 1;
        let row = txn
            .vertex(db, hold_vid)?
            .ok_or_else(|| KernelError::Corrupt("a due hold is missing".into()))?;
        let hold = crate::entry_storage::decode_staged(&txn, db, &row)?;
        if hold.entry_digest != d.hold.entry_digest || hold.proposal.class != EntryClass::PENDING {
            return Err(KernelError::Corrupt(format!(
                "due hold {:032x} changed under the sweep",
                hold_vid.0
            )));
        }
        let rvid = resolution_vid(hold_vid);
        witness.substrate_rows_read += 1;
        if txn.vertex(db, rvid)?.is_some() {
            txn.abort();
            return Ok(Err(conflict(
                "the sweep batch",
                format!("hold {:032x} was resolved", hold_vid.0),
            )));
        }
        // Period law for the release, in the hold's own period: Appendix C
        // admits Voids/Expires in every state but Future.
        let period = limit::period_code(book, &hold.proposal)?;
        let pvid = period_vid(&book.calendar.id, &period);
        witness.substrate_rows_read += 1;
        let state_scalar = txn.vertex_scalar(db, pvid, property::STATE)?;
        let state = state_from_scalar(state_scalar.as_ref())
            .ok_or_else(|| KernelError::Corrupt(format!("period `{period}` state mirror")))?;
        if let Err(r) = expires_admissible(matrix, state, &period, &req.capability) {
            txn.abort();
            return Ok(Err(r));
        }
        let description = match describe(&format!(
            "expired by the sweep at tick {} ns (deadline {} ns)",
            tick.observed_utc_ns, d.deadline_ns
        )) {
            Ok(sealed) => sealed,
            Err(e) => {
                txn.abort();
                return Err(e);
            }
        };
        let proposal = expires_proposal(
            book,
            req.principal_ref,
            &hold,
            hold_vid,
            tick,
            tick_digest,
            description,
        );
        if let Err(r) = policy::authorize_approvals(
            &txn,
            db,
            book,
            &[],
            &proposal.proposal_digest()?,
            epoch,
            &fa_policy::sod::posting_key("Resolution", state, false),
            0,
            preparer,
        )? {
            txn.abort();
            return Ok(Err(r));
        }
        witness.substrate_rows_read += 1;
        if let Err(refusal) = crate::outcome::require_fresh_key(&txn, db, book, &proposal, rvid)? {
            txn.abort();
            return Ok(Err(refusal));
        }
        let entry = proposal.seal(Vec::new(), None)?;
        let mirrors = crate::entry_storage::stored_mirrors(&entry)?;
        let mut next_tracker = tracker.checkpoint();
        next_tracker.create_vertex(relation::IN_PERIOD, rvid, 1, &mirrors);
        next_tracker.record_object_stage(relation::IN_PERIOD, &entry.encode()?);
        next_tracker.record_entry_outcome_claim(relation::IN_PERIOD, &entry.proposal);
        next_tracker.add_edge(relation::IN_PERIOD, &[]);
        next_tracker.add_edge(
            relation::RESOLVES,
            &[(property::DISPOSITION, CanonicalScalar::Int(2))],
        );
        let cell_reserve = (cells.len() + hold.proposal.legs.len()).saturating_mul(400) + 4096;
        if !expired.is_empty()
            && next_tracker.total_bytes().saturating_add(cell_reserve)
                > fa_model::limits::MAX_BATCH_TEMPLATE_BYTES
        {
            break;
        }
        release_hold(&txn, db, &mut accounts, &mut cells, &hold.proposal, &period)?;
        entries.create_vertex(rvid, vec![label::ENTRY], mirrors);
        crate::entry_storage::stage(&ctx.query(), &mut entries, &entry, rvid)?;
        crate::outcome::stage_entry(&mut entries, &entry, rvid)?;
        entries.add_edge(edge_id(relation::IN_PERIOD, rvid, pvid), rvid, pvid, vec![]);
        resolves.add_edge(
            edge_id(relation::RESOLVES, rvid, hold_vid),
            rvid,
            hold_vid,
            vec![(property::DISPOSITION, CanonicalScalar::Int(2))],
        );
        next_tracker.commit();
        expired.push((d.hold, entry.entry_ref(rvid)));
    }
    remaining_due += due.len() - expired.len();
    due.truncate(expired.len());
    witness.substrate_rows_read += accounts.len() + cells.len();

    let last = due
        .last()
        .map(|d| d.hold.vid)
        .ok_or_else(|| KernelError::Corrupt("an empty sweep batch".into()))?;
    let next = Cursor {
        tick: tick.entry,
        last_pending: last,
    };
    let cvid = sweep_cursor_vid(tick.entry, last);
    witness.substrate_rows_read += 1;
    if txn.vertex(db, cvid)?.is_some() {
        txn.abort();
        return Ok(Err(conflict(
            "the sweep batch",
            "its cursor is already journaled",
        )));
    }
    let description = match describe(&format!(
        "expiry sweep at tick {} ns: {} expired, {remaining_due} due after this batch",
        tick.observed_utc_ns,
        expired.len()
    )) {
        Ok(sealed) => sealed,
        Err(e) => {
            txn.abort();
            return Err(e);
        }
    };
    let cursor_entry = cursor_proposal(
        book,
        req.principal_ref,
        SWEEP_EXPIRY,
        next,
        cvid,
        tick,
        tick_digest,
        description,
    )?;
    if let Err(r) = policy::authorize_approvals(
        &txn,
        db,
        book,
        &[],
        &cursor_entry.proposal_digest()?,
        epoch,
        &sweep_key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let cursor_entry = cursor_entry.seal(Vec::new(), None)?;
    entries.create_vertex(cvid, vec![label::ENTRY], entry_mirrors(&cursor_entry)?);
    for (cell, run) in &cells {
        run.before.stage(&run.after, *cell, &mut entries)?;
    }
    entries.compare_and_set_vertex_property(
        book_root(),
        property::SWEEP_CURSOR,
        witnessed_cursor,
        next.scalar()?,
        WriteMismatchPolicy::AbortWrite,
    );
    txn.write_ordered(db, vec![entries, resolves])?;
    match txn.commit_with_crash(db, &ctx.commit(), crash_at).await {
        Ok(seq) => Ok(Ok((
            Some(SweepBatch {
                tick,
                expired,
                cursor_entry: cursor_entry.entry_ref(cvid),
                recorded_at: seq,
                remaining_due,
            }),
            witness,
        ))),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(conflict("a witness of this sweep batch", detail)))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => Ok(Err(conflict(
            "this sweep batch",
            "the cursor or a limit cell moved",
        ))),
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "a hold in this sweep batch was resolved concurrently (one resolution per hold, by identity)",
            "plan §5.4 (a manual void racing the sweep is an AlreadyLive point conflict)",
            "rerun the sweep; the resolved hold is no longer due",
        ))),
        Err(e) => Err(e.into()),
    }
}

/// The expiry, scheduled-reversal, and recurring batches of one full sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub expiry: Vec<SweepBatch>,
    pub reversals: Vec<crate::schedule::ReversalBatch>,
    pub recurring: Vec<crate::recurring::RecurringBatch>,
    /// The executor expired after a commit. The batches above remain
    /// recorded. A current System capability can resume the sweep.
    pub stopped: Option<Refusal>,
}

/// Drain expiry, scheduled reversals, and recurring entries under the latest
/// tick (plan §5.4 and §7.6). A batch-level refusal stops the sweep. Individual
/// recurring refusals are reported once, and independent schedules keep going.
/// If a committed batch exhausts the executor's lifetime, return the batches
/// already run along with the refusal to continue.
pub async fn sweep<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    describe: &mut Describe<'_>,
) -> Outcome<Swept> {
    let mut out = Swept::default();
    loop {
        match sweep_batch(db, ctx, book, req, describe).await? {
            Err(r) => return Ok(Err(r)),
            Ok(None) => break,
            Ok(Some(batch)) => {
                let done = batch.remaining_due == 0;
                let current = fa_policy::current(&req.capability, batch.recorded_at);
                out.expiry.push(batch);
                if let Err(denial) = current {
                    out.stopped = Some(policy::refusal(&denial));
                    return Ok(Ok(out));
                }
                if done {
                    break;
                }
            }
        }
    }
    loop {
        match crate::schedule::sweep_reversals_batch(db, ctx, book, req, describe).await? {
            Err(r) => return Ok(Err(r)),
            Ok(None) => break,
            Ok(Some(batch)) => {
                let done = batch.remaining == 0;
                let current = batch
                    .recorded_at
                    .map_or(Ok(()), |seq| fa_policy::current(&req.capability, seq));
                out.reversals.push(batch);
                if let Err(denial) = current {
                    out.stopped = Some(policy::refusal(&denial));
                    return Ok(Ok(out));
                }
                if done {
                    break;
                }
            }
        }
    }
    let mut recurring_history = None;
    loop {
        match crate::recurring::sweep_recurring_batch_with_history(
            db,
            ctx,
            book,
            req,
            &mut recurring_history,
        )
        .await?
        {
            Err(r) => return Ok(Err(r)),
            Ok(None) => break,
            Ok(Some(batch)) => {
                let more = batch.more;
                out.recurring.push(batch);
                if !more {
                    break;
                }
                if req.capability.expires_at().is_some() {
                    let head = ctx.query().with_restriction(|| db.frontier())?;
                    if let Err(denial) = fa_policy::current(&req.capability, head) {
                        out.stopped = Some(policy::refusal(&denial));
                        break;
                    }
                }
            }
        }
    }
    // A later batch can retry an occurrence after another schedule posts.
    // Keep the last refusal for each occurrence that still has no posting.
    let mut reported_or_posted = BTreeSet::new();
    for batch in out.recurring.iter_mut().rev() {
        reported_or_posted.extend(batch.posted.iter().map(|entry| entry.vid));
        batch.blocked.retain(|blocked| {
            let schedule = crate::recurring::recurring_schedule_vid(book.book_id, &blocked.name);
            reported_or_posted.insert(crate::recurring::recurring_occurrence_vid(
                schedule,
                blocked.index,
            ))
        });
    }
    Ok(Ok(out))
}

pub(crate) fn sweep_index_digest(book_id: Id128, payload: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:sweep-index-payload:v1");
    h.update(&book_id.0);
    h.update(payload);
    h.finalize().0
}

pub(crate) fn sweep_page_digest(book_id: Id128, kind: u8, page: u32, payload: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:sweep-index-page-payload:v1");
    h.update(&book_id.0);
    h.update(&[kind]);
    h.update(&page.to_le_bytes());
    h.update(payload);
    h.finalize().0
}

pub(crate) fn encode_sweep_index_state(state: &SweepIndexState) -> Result<Vec<u8>, KernelError> {
    let mut w = Writer::new();
    w.fixed(SWEEP_INDEX_MAGIC)
        .u16(SWEEP_INDEX_VERSION)
        .fixed(&state.book_id.0)
        .u64(state.through.0);
    w.opt(state.latest_corroborated_tick.as_ref(), |w, (seq, tick)| {
        w.u64(seq.0).u64(tick.observed_utc_ns).u128(tick.entry.0);
    });
    w.list(&state.hold_pages, |w, m| {
        w.u32(m.page)
            .i128(m.min_key)
            .i128(m.max_key)
            .u32(m.count)
            .fixed(&m.digest);
    });
    w.list(&state.schedule_pages, |w, m| {
        w.u32(m.page)
            .i128(m.min_key)
            .i128(m.max_key)
            .u32(m.count)
            .fixed(&m.digest);
    });
    w.finish().map_err(|e| KernelError::Corrupt(e.to_string()))
}

pub(crate) fn decode_sweep_index_state(payload: &[u8]) -> Result<SweepIndexState, KernelError> {
    let read = || -> Result<SweepIndexState, fa_model::DecodeError> {
        let mut r = Reader::new(payload);
        if &r.fixed::<4>("sweep-index.magic")? != SWEEP_INDEX_MAGIC
            || r.u16("sweep-index.version")? != SWEEP_INDEX_VERSION
        {
            return Err(r.invalid("sweep-index.format"));
        }
        let book_id = Id128(r.fixed::<16>("sweep-index.book_id")?);
        let through = CommitSeq(r.u64("sweep-index.through")?);
        let latest_corroborated_tick = r.opt("sweep-index.latest_corroborated_tick", |r| {
            let seq = CommitSeq(r.u64("sweep-index.tick_seq")?);
            let observed_utc_ns = r.u64("sweep-index.tick_ns")?;
            let entry = VId(r.u128("sweep-index.tick_vid")?);
            Ok((
                seq,
                Tick {
                    observed_utc_ns,
                    entry,
                },
            ))
        })?;
        let read_meta = |r: &mut Reader<'_>| -> Result<SweepIndexPageMeta, fa_model::DecodeError> {
            let page = r.u32("sweep-index.page")?;
            let min_key = r.i128("sweep-index.min_key")?;
            let max_key = r.i128("sweep-index.max_key")?;
            let count = r.u32("sweep-index.count")?;
            let digest = r.fixed::<32>("sweep-index.page_digest")?;
            if count == 0 || count as usize > SWEEP_INDEX_PAGE_SIZE || min_key > max_key {
                return Err(r.invalid("sweep-index.page_meta"));
            }
            Ok(SweepIndexPageMeta {
                page,
                min_key,
                max_key,
                count,
                digest,
            })
        };
        let hold_pages = r.list(
            fa_model::limits::MAX_BATCH_ENTRIES,
            "sweep-index.hold_pages",
            read_meta,
        )?;
        let schedule_pages = r.list(
            fa_model::limits::MAX_BATCH_ENTRIES,
            "sweep-index.schedule_pages",
            read_meta,
        )?;
        r.finish()?;
        Ok(SweepIndexState {
            book_id,
            through,
            latest_corroborated_tick,
            hold_pages,
            schedule_pages,
        })
    };
    read().map_err(|e| KernelError::Corrupt(format!("sweep index state: {e}")))
}

pub(crate) fn encode_hold_page(holds: &[IndexedHold]) -> Result<Vec<u8>, KernelError> {
    let mut w = Writer::new();
    w.fixed(SWEEP_INDEX_PAGE_MAGIC)
        .u16(SWEEP_INDEX_VERSION)
        .u8(SWEEP_EXPIRY);
    w.list(holds, |w, h| {
        w.u128(h.hold.vid.0)
            .fixed(&h.hold.entry_digest)
            .u64(h.recorded_at.0)
            .u64(h.deadline_ns);
    });
    w.finish().map_err(|e| KernelError::Corrupt(e.to_string()))
}

pub(crate) fn decode_hold_page(payload: &[u8]) -> Result<Vec<IndexedHold>, KernelError> {
    let read = || -> Result<Vec<IndexedHold>, fa_model::DecodeError> {
        let mut r = Reader::new(payload);
        if &r.fixed::<4>("sweep-page.magic")? != SWEEP_INDEX_PAGE_MAGIC
            || r.u16("sweep-page.version")? != SWEEP_INDEX_VERSION
            || r.u8("sweep-page.kind")? != SWEEP_EXPIRY
        {
            return Err(r.invalid("sweep-page.format"));
        }
        let holds = r.list(SWEEP_INDEX_PAGE_SIZE, "sweep-page.holds", |r| {
            let vid = VId(r.u128("sweep-page.hold_vid")?);
            let entry_digest = r.fixed::<32>("sweep-page.hold_digest")?;
            let recorded_at = CommitSeq(r.u64("sweep-page.recorded_at")?);
            let deadline_ns = r.u64("sweep-page.deadline_ns")?;
            Ok(IndexedHold {
                hold: EntryRef { vid, entry_digest },
                recorded_at,
                deadline_ns,
            })
        })?;
        r.finish()?;
        Ok(holds)
    };
    read().map_err(|e| KernelError::Corrupt(format!("sweep hold page: {e}")))
}

pub(crate) fn encode_schedule_page(
    schedules: &[crate::schedule::Schedule],
) -> Result<Vec<u8>, KernelError> {
    let mut w = Writer::new();
    w.fixed(SWEEP_INDEX_PAGE_MAGIC)
        .u16(SWEEP_INDEX_VERSION)
        .u8(crate::schedule::SWEEP_REVERSAL);
    w.list(schedules, |w, s| {
        w.u128(s.vid.0)
            .u128(s.target.vid.0)
            .fixed(&s.target.entry_digest)
            .i32(s.reverse_on.0)
            .str(&s.period)
            .str(&s.exec_op)
            .fixed(&s.effects_digest)
            .u64(s.recorded_at.0);
    });
    w.finish().map_err(|e| KernelError::Corrupt(e.to_string()))
}

pub(crate) fn decode_schedule_page(
    payload: &[u8],
) -> Result<Vec<crate::schedule::Schedule>, KernelError> {
    let read = || -> Result<Vec<crate::schedule::Schedule>, fa_model::DecodeError> {
        let mut r = Reader::new(payload);
        if &r.fixed::<4>("sweep-page.magic")? != SWEEP_INDEX_PAGE_MAGIC
            || r.u16("sweep-page.version")? != SWEEP_INDEX_VERSION
            || r.u8("sweep-page.kind")? != crate::schedule::SWEEP_REVERSAL
        {
            return Err(r.invalid("sweep-page.format"));
        }
        let schedules = r.list(SWEEP_INDEX_PAGE_SIZE, "sweep-page.schedules", |r| {
            let vid = VId(r.u128("sweep-page.schedule_vid")?);
            let target_vid = VId(r.u128("sweep-page.target_vid")?);
            let entry_digest = r.fixed::<32>("sweep-page.target_digest")?;
            let reverse_on = DateDay(r.i32("sweep-page.reverse_on")?);
            let period = r.str(64, "sweep-page.period")?.to_string();
            let exec_op = r.str(64, "sweep-page.exec_op")?.to_string();
            let effects_digest = r.fixed::<32>("sweep-page.effects_digest")?;
            let recorded_at = CommitSeq(r.u64("sweep-page.recorded_at")?);
            Ok(crate::schedule::Schedule {
                vid,
                target: EntryRef {
                    vid: target_vid,
                    entry_digest,
                },
                reverse_on,
                period,
                exec_op,
                effects_digest,
                recorded_at,
            })
        })?;
        r.finish()?;
        Ok(schedules)
    };
    read().map_err(|e| KernelError::Corrupt(format!("sweep schedule page: {e}")))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SweepDeltaTail {
    pub latest_corroborated_tick: Option<(CommitSeq, Tick)>,
    pub added_holds: BTreeMap<VId, IndexedHold>,
    pub resolved_holds: BTreeSet<VId>,
    pub added_schedules: BTreeMap<VId, crate::schedule::Schedule>,
    pub reversed_targets: BTreeSet<VId>,
    pub witness: SweepReadWitness,
}

pub(crate) fn load_servable_sweep_index<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
) -> Result<Option<(SweepIndexState, CanonicalScalar)>, KernelError> {
    let basis = db.frontier()?;
    let Some(row) = db.vertex(sweep_index_vid())? else {
        return Ok(None);
    };
    if row.labels != vec![label::REGISTER_STATE] {
        return Ok(None);
    }
    let Ok(owner) = bytes(&row, property::BOOK_ID, "sweep-index.book") else {
        return Ok(None);
    };
    let Ok(book_id_bytes): Result<[u8; 16], _> = owner.try_into() else {
        return Ok(None);
    };
    let book_id = Id128(book_id_bytes);
    let Ok(payload) = bytes(&row, property::FA_PAYLOAD, "sweep-index.payload") else {
        return Ok(None);
    };
    let Ok(digest) = bytes(&row, property::FA_DIGEST, "sweep-index.digest") else {
        return Ok(None);
    };
    if digest.as_slice() != &sweep_index_digest(book_id, &payload)[..] {
        return Ok(None);
    }
    let Ok(state) = decode_sweep_index_state(&payload) else {
        return Ok(None);
    };
    if state.book_id != book_id || state.through > basis {
        return Ok(None);
    }
    Ok(Some((state, scalar_bytes("sweep-index.payload", payload)?)))
}

fn deadline_with_tracked_tick<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    seq: CommitSeq,
    timeout_ns: u64,
    tracked: Option<(CommitSeq, Tick)>,
) -> Result<u64, KernelError> {
    if let Some((tick_seq, tick)) = tracked
        && tick_seq < seq
    {
        return tick.observed_utc_ns.checked_add(timeout_ns).ok_or_else(|| {
            KernelError::Corrupt(format!(
                "a timed hold committed at {} has a deadline beyond u64",
                seq.0
            ))
        });
    }
    deadline(db, seq, timeout_ns)
}

pub(crate) fn fold_sweep_delta_tail<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    from: CommitSeq,
    initial_tick: Option<(CommitSeq, Tick)>,
) -> Result<Option<SweepDeltaTail>, KernelError> {
    let batches = match db.delta_since(from) {
        Ok(b) => b,
        Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut tail = SweepDeltaTail {
        latest_corroborated_tick: initial_tick,
        ..SweepDeltaTail::default()
    };
    // A checksum binds the cached fields to one another, not to the instant
    // in the journal. Validate the carried anchor before using it to date
    // a hold or replace an uncorroborated latest observation.
    if let Some((seq, tick)) = initial_tick {
        tail.witness.substrate_rows_read += 1;
        let Some(row) = db.vertex_at(tick.entry, from)? else {
            return Ok(None);
        };
        if row.created_at != seq || !matches!(tick_corroborated(&row, tick), Ok(true)) {
            return Ok(None);
        }
    }
    for batch in batches {
        tail.witness.delta_batches_read += 1;
        let seq = batch.commit_seq();
        let mut batch_entries = Vec::new();
        let mut batch_schedules = Vec::new();
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                // Immutable-entry changes cannot be carried as creation-only
                // work. A fragment edit is just as material as a root edit;
                // force the authoritative refold instead of retaining stale
                // deadlines or target digests from the index.
                let changed = match row {
                    DeltaRow::Property {
                        elem: fgdb_delta_types::ElementId::Vertex(vid),
                        ..
                    }
                    | DeltaRow::LabelMembership { vid, .. }
                    | DeltaRow::DeleteVertex { vid, .. } => Some(*vid),
                    _ => None,
                };
                if let Some(vid) = changed {
                    let previous = CommitSeq(seq.0.saturating_sub(1));
                    tail.witness.substrate_rows_read += 1;
                    let prior = db.vertex_at(vid, previous)?;
                    let observed = match prior {
                        Some(row) => Some(row),
                        None => {
                            tail.witness.substrate_rows_read += 1;
                            db.vertex_at(vid, seq)?
                        }
                    };
                    if observed.is_some_and(|row| {
                        row.labels.iter().any(|label| {
                            matches!(
                                *label,
                                label::ENTRY | label::ENTRY_FRAGMENT | label::REVERSAL_SCHEDULE
                            )
                        })
                    }) {
                        return Ok(None);
                    }
                }
                if let DeltaRow::CreateVertex {
                    vid,
                    labels,
                    props,
                    birth_ordinal,
                    ..
                } = row
                {
                    if labels.contains(&label::REVERSAL_SCHEDULE) {
                        let vrow = VertexRow {
                            vid: *vid,
                            labels: labels.clone(),
                            props: props.clone(),
                            created_at: seq,
                            birth_ordinal: *birth_ordinal,
                            retired_at: None,
                        };
                        batch_schedules.push(crate::schedule::decode_schedule(&vrow)?);
                        continue;
                    }
                    if !labels.contains(&label::ENTRY) {
                        continue;
                    }
                    let class_tag = props.iter().find_map(|(k, v)| {
                        if *k == property::CLASS
                            && let CanonicalScalar::Int(c) = stored_scalar(v)
                        {
                            u16::try_from(*c).ok()
                        } else {
                            None
                        }
                    });
                    if !matches!(
                        class_tag,
                        Some(c)
                            if c == EntryClass::TIME_CONTROL.0
                                || c == EntryClass::PENDING.0
                                || c == EntryClass::RESOLUTION.0
                                || c == EntryClass::REVERSAL.0
                    ) {
                        continue;
                    }
                    // A large Entry's delta contains its storage manifest.
                    // Resolve the original root at this publication, where
                    // its same-commit fragments are already visible.
                    let root = VertexRow {
                        vid: *vid,
                        labels: labels.clone(),
                        props: props.clone(),
                        created_at: seq,
                        birth_ordinal: *birth_ordinal,
                        retired_at: None,
                    };
                    let entry = crate::entry_storage::decode_at(db, &root, seq)?;
                    if matches!(prop(&root, property::FA_PAYLOAD), Some(CanonicalScalar::Bytes(raw))
                        if crate::entry_storage::is_stored_entry_payload(raw.as_slice()))
                    {
                        // Reassembly checks each current fragment and its
                        // two historical birth witnesses.
                        tail.witness.substrate_rows_read +=
                            3 * entry.encode()?.len().div_ceil(crate::object::CHUNK_BYTES);
                    }
                    batch_entries.push((*vid, entry));
                }
            }
        }
        batch_entries.sort_by_key(|(vid, _)| vid.0);
        batch_schedules.sort_by_key(|s| s.vid.0);
        for s in batch_schedules {
            tail.added_schedules.insert(s.target.vid, s);
        }
        for (vid, entry) in batch_entries {
            match entry.proposal.class {
                EntryClass::TIME_CONTROL => {
                    if let Some(ControlPayload::TimeTick {
                        observed_utc_ns,
                        monotonic_ok: true,
                        ..
                    }) = entry.proposal.control
                    {
                        let candidate = (
                            seq,
                            Tick {
                                observed_utc_ns,
                                entry: vid,
                            },
                        );
                        if tail
                            .latest_corroborated_tick
                            .is_none_or(|(s, t)| (candidate.0, candidate.1.entry) > (s, t.entry))
                        {
                            tail.latest_corroborated_tick = Some(candidate);
                        }
                    }
                }
                EntryClass::PENDING => {
                    if let Some(Pending {
                        timeout_ns: Some(timeout),
                        ..
                    }) = entry.proposal.pending
                    {
                        let deadline_ns = deadline_with_tracked_tick(
                            db,
                            seq,
                            timeout,
                            tail.latest_corroborated_tick,
                        )?;
                        tail.added_holds.insert(
                            vid,
                            IndexedHold {
                                hold: entry.entry_ref(vid),
                                recorded_at: seq,
                                deadline_ns,
                            },
                        );
                    }
                }
                EntryClass::RESOLUTION => {
                    if let Some(Pending {
                        resolution_of: Some(target),
                        ..
                    }) = entry.proposal.pending
                    {
                        tail.added_holds.remove(&target.vid);
                        tail.resolved_holds.insert(target.vid);
                    }
                }
                EntryClass::REVERSAL => {
                    for sup in &entry.proposal.supersession {
                        if sup.kind == SupersessionKind::Reverses {
                            tail.added_schedules.remove(&sup.target.vid);
                            tail.reversed_targets.insert(sup.target.vid);
                        }
                    }
                }
                _ => {
                    tail.witness.unrelated_entries_decoded += 1;
                }
            }
        }
    }
    Ok(Some(tail))
}

fn indexed_latest_corroborated_tick<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
) -> Result<Option<Tick>, KernelError> {
    let Some((state, _)) = load_servable_sweep_index(db)? else {
        return Ok(None);
    };
    let Some(tail) = fold_sweep_delta_tail(db, state.through, state.latest_corroborated_tick)?
    else {
        return Ok(None);
    };
    Ok(tail.latest_corroborated_tick.map(|(_, t)| t))
}

fn read_hold_page_checked<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    meta: &SweepIndexPageMeta,
) -> Result<Option<Vec<IndexedHold>>, KernelError> {
    let Some(row) = db.vertex(sweep_index_page_vid(SWEEP_EXPIRY, meta.page))? else {
        return Ok(None);
    };
    if row.labels != vec![label::REGISTER_STATE] {
        return Ok(None);
    }
    let Ok(owner) = bytes(&row, property::BOOK_ID, "sweep-page.book") else {
        return Ok(None);
    };
    if owner.as_slice() != &book_id.0[..] {
        return Ok(None);
    }
    let Ok(payload) = bytes(&row, property::FA_PAYLOAD, "sweep-page.payload") else {
        return Ok(None);
    };
    let Ok(digest) = bytes(&row, property::FA_DIGEST, "sweep-page.digest") else {
        return Ok(None);
    };
    if digest.as_slice() != &meta.digest[..]
        || sweep_page_digest(book_id, SWEEP_EXPIRY, meta.page, &payload) != meta.digest
    {
        return Ok(None);
    }
    let Ok(holds) = decode_hold_page(&payload) else {
        return Ok(None);
    };
    if holds.len() != meta.count as usize
        || holds.first().map(|h| i128::from(h.deadline_ns)) != Some(meta.min_key)
        || holds.last().map(|h| i128::from(h.deadline_ns)) != Some(meta.max_key)
    {
        return Ok(None);
    }
    Ok(Some(holds))
}

pub(crate) fn read_schedule_page_checked<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    meta: &SweepIndexPageMeta,
) -> Result<Option<Vec<crate::schedule::Schedule>>, KernelError> {
    let Some(row) = db.vertex(sweep_index_page_vid(
        crate::schedule::SWEEP_REVERSAL,
        meta.page,
    ))?
    else {
        return Ok(None);
    };
    if row.labels != vec![label::REGISTER_STATE] {
        return Ok(None);
    }
    let Ok(owner) = bytes(&row, property::BOOK_ID, "sweep-page.book") else {
        return Ok(None);
    };
    if owner.as_slice() != &book_id.0[..] {
        return Ok(None);
    }
    let Ok(payload) = bytes(&row, property::FA_PAYLOAD, "sweep-page.payload") else {
        return Ok(None);
    };
    let Ok(digest) = bytes(&row, property::FA_DIGEST, "sweep-page.digest") else {
        return Ok(None);
    };
    if digest.as_slice() != &meta.digest[..]
        || sweep_page_digest(
            book_id,
            crate::schedule::SWEEP_REVERSAL,
            meta.page,
            &payload,
        ) != meta.digest
    {
        return Ok(None);
    }
    let Ok(schedules) = decode_schedule_page(&payload) else {
        return Ok(None);
    };
    if schedules.len() != meta.count as usize
        || schedules.first().map(|s| i128::from(s.reverse_on.0)) != Some(meta.min_key)
        || schedules.last().map(|s| i128::from(s.reverse_on.0)) != Some(meta.max_key)
    {
        return Ok(None);
    }
    Ok(Some(schedules))
}

fn indexed_due_holds<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: Tick,
) -> Result<Option<(Vec<DueHold>, SweepReadWitness)>, KernelError> {
    let Some((state, _)) = load_servable_sweep_index(db)? else {
        return Ok(None);
    };
    let Some(mut tail) = fold_sweep_delta_tail(db, state.through, state.latest_corroborated_tick)?
    else {
        return Ok(None);
    };
    tail.witness.used_index = true;
    // 1 vertex read for `sweep_index_vid()`.
    tail.witness.substrate_rows_read += 1;

    let cutoff = i128::from(at.observed_utc_ns);
    let mut due = Vec::new();
    for meta in &state.hold_pages {
        if meta.min_key > cutoff {
            continue;
        }
        tail.witness.pages_read += 1;
        tail.witness.substrate_rows_read += 1;
        let Some(holds) = read_hold_page_checked(db, state.book_id, meta)? else {
            return Ok(None);
        };
        for h in holds {
            if h.deadline_ns > at.observed_utc_ns || tail.resolved_holds.contains(&h.hold.vid) {
                continue;
            }
            tail.witness.candidates_read += 1;
            tail.witness.substrate_rows_read += 1;
            if db.vertex(resolution_vid(h.hold.vid))?.is_some() {
                continue;
            }
            due.push(DueHold {
                hold: h.hold,
                recorded_at: h.recorded_at,
                deadline_ns: h.deadline_ns,
            });
        }
    }
    for h in tail.added_holds.into_values() {
        if h.deadline_ns > at.observed_utc_ns || tail.resolved_holds.contains(&h.hold.vid) {
            continue;
        }
        tail.witness.candidates_read += 1;
        tail.witness.substrate_rows_read += 1;
        if db.vertex(resolution_vid(h.hold.vid))?.is_some() {
            continue;
        }
        due.push(DueHold {
            hold: h.hold,
            recorded_at: h.recorded_at,
            deadline_ns: h.deadline_ns,
        });
    }
    due.sort_by_key(|d| (d.recorded_at, d.hold.vid));
    Ok(Some((due, tail.witness)))
}

#[allow(clippy::type_complexity)]
fn refold_sweep_index_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    through: CommitSeq,
) -> Result<
    (
        Option<(CommitSeq, Tick)>,
        Vec<IndexedHold>,
        Vec<crate::schedule::Schedule>,
    ),
    KernelError,
> {
    let rows = if through == db.frontier()? {
        crate::op_witness::vertices(db)?
    } else {
        crate::op_witness::vertices_at(db, through)?
    };
    let mut latest_corroborated: Option<(CommitSeq, Tick)> = None;
    let mut pending_rows = Vec::new();
    let mut schedule_rows = Vec::new();
    for row in rows {
        if row.created_at > through {
            continue;
        }
        if row.labels.contains(&label::REVERSAL_SCHEDULE) {
            schedule_rows.push(row);
            continue;
        }
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let class_tag = match prop(&row, property::CLASS) {
            Some(CanonicalScalar::Int(c)) => u16::try_from(*c).ok(),
            _ => None,
        };
        if class_tag == Some(EntryClass::TIME_CONTROL.0) {
            let entry = decode_entry(&row)?;
            if let Some(ControlPayload::TimeTick {
                observed_utc_ns,
                monotonic_ok: true,
                ..
            }) = entry.proposal.control
            {
                let candidate = (
                    row.created_at,
                    Tick {
                        observed_utc_ns,
                        entry: row.vid,
                    },
                );
                if latest_corroborated
                    .is_none_or(|(s, t)| (candidate.0, candidate.1.entry) > (s, t.entry))
                {
                    latest_corroborated = Some(candidate);
                }
            }
        } else if class_tag == Some(EntryClass::PENDING.0) {
            pending_rows.push(row);
        }
    }
    let at_head = through == db.frontier()?;
    let mut holds = Vec::new();
    for row in pending_rows {
        let entry = crate::entry_storage::decode_at(db, &row, through)?;
        let Some(Pending {
            timeout_ns: Some(timeout),
            ..
        }) = entry.proposal.pending
        else {
            continue;
        };
        let resolved = if at_head {
            db.vertex(resolution_vid(row.vid))?.is_some()
        } else {
            db.vertex_at(resolution_vid(row.vid), through)?.is_some()
        };
        if resolved {
            continue;
        }
        let deadline_ns = deadline(db, row.created_at, timeout)?;
        holds.push(IndexedHold {
            hold: entry.entry_ref(row.vid),
            recorded_at: row.created_at,
            deadline_ns,
        });
    }
    holds.sort_by_key(|h| (h.deadline_ns, h.recorded_at, h.hold.vid));

    let mut schedules = Vec::new();
    for row in schedule_rows {
        let s = crate::schedule::decode_schedule(&row)?;
        let reversed = if at_head {
            db.vertex(reversal_vid(s.target.vid))?.is_some()
        } else {
            db.vertex_at(reversal_vid(s.target.vid), through)?.is_some()
        };
        if !reversed {
            schedules.push(s);
        }
    }
    schedules.sort_by_key(|s| (s.reverse_on, s.recorded_at, s.vid));
    Ok((latest_corroborated, holds, schedules))
}

#[allow(clippy::too_many_arguments)]
fn stage_sweep_index_write(
    book_id: Id128,
    through: CommitSeq,
    latest_corroborated_tick: Option<(CommitSeq, Tick)>,
    mut holds: Vec<IndexedHold>,
    mut schedules: Vec<crate::schedule::Schedule>,
    prev_hold_pages: usize,
    prev_schedule_pages: usize,
    checked_previous: Option<&SweepIndexState>,
    expected_root_payload: Option<CanonicalScalar>,
) -> Result<(SweepIndexState, WriteBatch), KernelError> {
    holds.sort_by_key(|h| (h.deadline_ns, h.recorded_at, h.hold.vid));
    schedules.sort_by_key(|s| (s.reverse_on, s.recorded_at, s.vid));

    let mut batch = WriteBatch::new(relation::IN_BOOK);
    let mut hold_pages = Vec::new();
    for (idx, chunk) in holds.chunks(SWEEP_INDEX_PAGE_SIZE).enumerate() {
        let page = u32::try_from(idx)
            .map_err(|_| KernelError::Corrupt("sweep index hold page overflow".into()))?;
        let page_bytes = encode_hold_page(chunk)?;
        let digest = sweep_page_digest(book_id, SWEEP_EXPIRY, page, &page_bytes);
        let min_key = i128::from(chunk.first().map_or(0, |h| h.deadline_ns));
        let max_key = i128::from(chunk.last().map_or(0, |h| h.deadline_ns));
        let meta = SweepIndexPageMeta {
            page,
            min_key,
            max_key,
            count: chunk.len() as u32,
            digest,
        };
        // Reuse only pages whose stored bytes were checked at this writer
        // basis. A rebuild deliberately passes None: a matching root digest
        // alone cannot establish that a damaged page needs no repair.
        let unchanged = checked_previous.and_then(|s| s.hold_pages.get(idx)) == Some(&meta);
        hold_pages.push(meta);
        if unchanged {
            continue;
        }
        let pvid = sweep_index_page_vid(SWEEP_EXPIRY, page);
        batch.ensure_vertex(pvid, vec![label::REGISTER_STATE], Vec::new());
        batch.set_vertex_label(pvid, label::REGISTER_STATE, true);
        batch.set_vertex_property(
            pvid,
            property::BOOK_ID,
            Some(scalar_bytes("sweep-page.book", book_id.0.to_vec())?),
        );
        batch.set_vertex_property(
            pvid,
            property::FA_DIGEST,
            Some(scalar_bytes("sweep-page.digest", digest.to_vec())?),
        );
        batch.set_vertex_property(
            pvid,
            property::FA_PAYLOAD,
            Some(scalar_bytes("sweep-page.payload", page_bytes)?),
        );
    }
    for old_idx in hold_pages.len()..prev_hold_pages {
        if let Ok(page) = u32::try_from(old_idx) {
            let pvid = sweep_index_page_vid(SWEEP_EXPIRY, page);
            batch.set_vertex_label(pvid, label::REGISTER_STATE, false);
            batch.set_vertex_property(pvid, property::FA_DIGEST, None);
            batch.set_vertex_property(pvid, property::FA_PAYLOAD, None);
        }
    }

    let mut schedule_pages = Vec::new();
    for (idx, chunk) in schedules.chunks(SWEEP_INDEX_PAGE_SIZE).enumerate() {
        let page = u32::try_from(idx)
            .map_err(|_| KernelError::Corrupt("sweep index schedule page overflow".into()))?;
        let page_bytes = encode_schedule_page(chunk)?;
        let digest = sweep_page_digest(book_id, crate::schedule::SWEEP_REVERSAL, page, &page_bytes);
        let min_key = i128::from(chunk.first().map_or(0, |s| s.reverse_on.0));
        let max_key = i128::from(chunk.last().map_or(0, |s| s.reverse_on.0));
        let meta = SweepIndexPageMeta {
            page,
            min_key,
            max_key,
            count: chunk.len() as u32,
            digest,
        };
        let unchanged = checked_previous.and_then(|s| s.schedule_pages.get(idx)) == Some(&meta);
        schedule_pages.push(meta);
        if unchanged {
            continue;
        }
        let pvid = sweep_index_page_vid(crate::schedule::SWEEP_REVERSAL, page);
        batch.ensure_vertex(pvid, vec![label::REGISTER_STATE], Vec::new());
        batch.set_vertex_label(pvid, label::REGISTER_STATE, true);
        batch.set_vertex_property(
            pvid,
            property::BOOK_ID,
            Some(scalar_bytes("sweep-page.book", book_id.0.to_vec())?),
        );
        batch.set_vertex_property(
            pvid,
            property::FA_DIGEST,
            Some(scalar_bytes("sweep-page.digest", digest.to_vec())?),
        );
        batch.set_vertex_property(
            pvid,
            property::FA_PAYLOAD,
            Some(scalar_bytes("sweep-page.payload", page_bytes)?),
        );
    }
    for old_idx in schedule_pages.len()..prev_schedule_pages {
        if let Ok(page) = u32::try_from(old_idx) {
            let pvid = sweep_index_page_vid(crate::schedule::SWEEP_REVERSAL, page);
            batch.set_vertex_label(pvid, label::REGISTER_STATE, false);
            batch.set_vertex_property(pvid, property::FA_DIGEST, None);
            batch.set_vertex_property(pvid, property::FA_PAYLOAD, None);
        }
    }

    let state = SweepIndexState {
        book_id,
        through,
        latest_corroborated_tick,
        hold_pages,
        schedule_pages,
    };
    let root_bytes = encode_sweep_index_state(&state)?;
    let root_digest = sweep_index_digest(book_id, &root_bytes);
    let rvid = sweep_index_vid();
    batch.ensure_vertex(rvid, vec![label::REGISTER_STATE], Vec::new());
    batch.set_vertex_label(rvid, label::REGISTER_STATE, true);
    batch.set_vertex_property(
        rvid,
        property::BOOK_ID,
        Some(scalar_bytes("sweep-index.book", book_id.0.to_vec())?),
    );
    batch.set_vertex_property(
        rvid,
        property::FA_DIGEST,
        Some(scalar_bytes("sweep-index.digest", root_digest.to_vec())?),
    );
    batch.compare_and_set_vertex_property(
        rvid,
        property::FA_PAYLOAD,
        expected_root_payload,
        scalar_bytes("sweep-index.payload", root_bytes)?,
        WriteMismatchPolicy::AbortWrite,
    );
    Ok((state, batch))
}

/// Discard any cached `SweepIndex` and rebuild it from the authoritative
/// journal at head (plan §5.4, §7.6, FA-CFG-02).
pub async fn rebuild_sweep_index<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> Result<SweepIndexState, KernelError> {
    let basis = db.frontier()?;
    let existing = db.vertex(sweep_index_vid())?;
    let expected_payload = existing
        .as_ref()
        .and_then(|r| prop(r, property::FA_PAYLOAD).cloned());
    let (prev_holds, prev_schedules) = existing
        .as_ref()
        .and_then(|r| bytes(r, property::FA_PAYLOAD, "sweep-index.payload").ok())
        .and_then(|b| decode_sweep_index_state(&b).ok())
        .map_or((0, 0), |s| (s.hold_pages.len(), s.schedule_pages.len()));
    let (latest_corroborated, holds, schedules) = refold_sweep_index_at(db, basis)?;
    let (state, batch) = stage_sweep_index_write(
        book.book_id,
        basis,
        latest_corroborated,
        holds,
        schedules,
        prev_holds,
        prev_schedules,
        None,
        expected_payload,
    )?;
    db.write(&ctx.commit(), batch).await?;
    Ok(state)
}

/// Advance the disposable `SweepIndex` over the committed delta stream to
/// the current frontier, skipping unrelated `Original` entries via their
/// `CLASS` mirror without decoding their payloads (plan §5.4, §7.6,
/// FA-CFG-02). Falls back to [`rebuild_sweep_index`] when no valid state
/// exists or the delta cursor has been retired. All existing page payloads
/// are checked before reuse, but only changed pages are republished. A tick
/// or unrelated posting therefore advances the root without allocating and
/// normalizing redundant writes for the entire pending-work backlog.
pub async fn advance_sweep_index<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> Result<SweepIndexState, KernelError> {
    Ok(advance_sweep_index_report(db, ctx, book).await?.state)
}

/// The same index advance, retaining whether this call reconstructed the
/// index rather than carrying its validated prior state over the delta tail.
pub async fn advance_sweep_index_report<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> Result<SweepIndexAdvance, KernelError> {
    let basis = db.frontier()?;
    let (from, mut holds_map, mut schedules_map, initial_tick, previous, expected) =
        match load_servable_sweep_index(db)? {
            Some((state, payload)) if state.book_id == book.book_id => {
                if state.through == basis {
                    return Ok(SweepIndexAdvance {
                        state,
                        rebuilt: false,
                    });
                }
                let mut hmap = BTreeMap::new();
                for meta in &state.hold_pages {
                    let Some(page_holds) = read_hold_page_checked(db, book.book_id, meta)? else {
                        return rebuild_sweep_index(db, ctx, book)
                            .await
                            .map(SweepIndexAdvance::reconstructed);
                    };
                    for h in page_holds {
                        hmap.insert(h.hold.vid, h);
                    }
                }
                let mut smap = BTreeMap::new();
                for meta in &state.schedule_pages {
                    let Some(page_schedules) = read_schedule_page_checked(db, book.book_id, meta)?
                    else {
                        return rebuild_sweep_index(db, ctx, book)
                            .await
                            .map(SweepIndexAdvance::reconstructed);
                    };
                    for s in page_schedules {
                        smap.insert(s.target.vid, s);
                    }
                }
                (
                    state.through,
                    hmap,
                    smap,
                    state.latest_corroborated_tick,
                    Some(state),
                    Some(payload),
                )
            }
            _ => {
                let existing = db.vertex(sweep_index_vid())?;
                if existing.is_some() {
                    return rebuild_sweep_index(db, ctx, book)
                        .await
                        .map(SweepIndexAdvance::reconstructed);
                }
                (
                    CommitSeq::ORIGIN,
                    BTreeMap::new(),
                    BTreeMap::new(),
                    None,
                    None,
                    None,
                )
            }
        };

    if let Err(err) = db.ensure_delta_window(&ctx.commit(), from).await {
        return match err {
            fgdb::RebuildError::Index {
                error: IndexError::CursorRetired { .. },
                ..
            } => rebuild_sweep_index(db, ctx, book)
                .await
                .map(SweepIndexAdvance::reconstructed),
            other => Err(fgdb::WriteError::from(other).into()),
        };
    }

    let Some(tail) = fold_sweep_delta_tail(db, from, initial_tick)? else {
        return rebuild_sweep_index(db, ctx, book)
            .await
            .map(SweepIndexAdvance::reconstructed);
    };
    // The index publication follows the source frontier it folded. Reuse
    // the validated pages if the one following commit changed no sweep input.
    // Republishing in that case would create another identical gap forever.
    if let Some(state) = &previous
        && from.0.checked_add(1) == Some(basis.0)
        && tail.witness.delta_batches_read == 1
        && tail.latest_corroborated_tick == initial_tick
        && tail.added_holds.is_empty()
        && tail.resolved_holds.is_empty()
        && tail.added_schedules.is_empty()
        && tail.reversed_targets.is_empty()
    {
        return Ok(SweepIndexAdvance {
            state: state.clone(),
            rebuilt: false,
        });
    }
    for resolved in &tail.resolved_holds {
        holds_map.remove(resolved);
    }
    for (vid, hold) in tail.added_holds {
        if !tail.resolved_holds.contains(&vid) && db.vertex(resolution_vid(vid))?.is_none() {
            holds_map.insert(vid, hold);
        }
    }
    for reversed in &tail.reversed_targets {
        schedules_map.remove(reversed);
    }
    for (target_vid, schedule) in tail.added_schedules {
        if !tail.reversed_targets.contains(&target_vid)
            && db.vertex(reversal_vid(target_vid))?.is_none()
        {
            schedules_map.insert(target_vid, schedule);
        }
    }

    let rebuilt = previous.is_none();
    let (state, batch) = stage_sweep_index_write(
        book.book_id,
        basis,
        tail.latest_corroborated_tick,
        holds_map.into_values().collect(),
        schedules_map.into_values().collect(),
        previous.as_ref().map_or(0, |s| s.hold_pages.len()),
        previous.as_ref().map_or(0, |s| s.schedule_pages.len()),
        previous.as_ref(),
        expected,
    )?;
    db.write(&ctx.commit(), batch).await?;
    Ok(SweepIndexAdvance { state, rebuilt })
}

/// Refold the authoritative journal and verify the disposable `SweepIndex`
/// root and all of its hold/schedule pages against the refold (plan §5.4,
/// §7.6, FA-CFG-02).
pub fn verify_sweep_index<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<SweepIndexVerification, KernelError> {
    let mut v = SweepIndexVerification::default();
    let Some(root_row) = db.vertex(sweep_index_vid())? else {
        for (kind, name) in [
            (SWEEP_EXPIRY, "hold"),
            (crate::schedule::SWEEP_REVERSAL, "schedule"),
        ] {
            if db
                .vertex(sweep_index_page_vid(kind, 0))?
                .is_some_and(|r| r.labels.contains(&label::REGISTER_STATE))
            {
                v.drift.push(format!(
                    "sweep index {name} page 0 exists without a sweep index root"
                ));
            }
        }
        return Ok(v);
    };
    v.index_present = true;
    if root_row.labels != vec![label::REGISTER_STATE] {
        v.drift
            .push("sweep index root does not carry label RegisterState".into());
        return Ok(v);
    }
    let owner = match bytes(&root_row, property::BOOK_ID, "sweep-index.book") {
        Ok(b) => b,
        Err(e) => {
            v.drift.push(format!("sweep index root book_id: {e}"));
            return Ok(v);
        }
    };
    if owner.as_slice() != &book.book_id.0[..] {
        v.drift
            .push("sweep index root book_id disagrees with book".into());
        return Ok(v);
    }
    let payload = match bytes(&root_row, property::FA_PAYLOAD, "sweep-index.payload") {
        Ok(b) => b,
        Err(e) => {
            v.drift.push(format!("sweep index root payload: {e}"));
            return Ok(v);
        }
    };
    let digest = match bytes(&root_row, property::FA_DIGEST, "sweep-index.digest") {
        Ok(b) => b,
        Err(e) => {
            v.drift.push(format!("sweep index root digest: {e}"));
            return Ok(v);
        }
    };
    if digest.as_slice() != &sweep_index_digest(book.book_id, &payload)[..] {
        v.drift.push("sweep index root checksum mismatch".into());
        return Ok(v);
    }
    let state = match decode_sweep_index_state(&payload) {
        Ok(s) => s,
        Err(e) => {
            v.drift.push(e.to_string());
            return Ok(v);
        }
    };
    v.through = Some(state.through);
    let frontier = db.frontier()?;
    if state.through > frontier {
        v.drift.push(format!(
            "sweep index cursor {} exceeds book frontier {}",
            state.through.0, frontier.0
        ));
        return Ok(v);
    }

    let mut stored_holds = Vec::new();
    for (idx, meta) in state.hold_pages.iter().enumerate() {
        v.pages_checked += 1;
        if meta.page as usize != idx {
            v.drift.push(format!(
                "sweep index hold page ordinal {} is out of sequence at {idx}",
                meta.page
            ));
        }
        match read_hold_page_checked(db, book.book_id, meta)? {
            Some(page_holds) => stored_holds.extend(page_holds),
            None => v.drift.push(format!(
                "sweep index hold page {} is missing, corrupted, or fails its digest/range check",
                meta.page
            )),
        }
    }

    let mut stored_schedules = Vec::new();
    for (idx, meta) in state.schedule_pages.iter().enumerate() {
        v.pages_checked += 1;
        if meta.page as usize != idx {
            v.drift.push(format!(
                "sweep index schedule page ordinal {} is out of sequence at {idx}",
                meta.page
            ));
        }
        match read_schedule_page_checked(db, book.book_id, meta)? {
            Some(page_schedules) => stored_schedules.extend(page_schedules),
            None => v.drift.push(format!(
                "sweep index schedule page {} is missing, corrupted, or fails its digest/range check",
                meta.page
            )),
        }
    }

    let (expected_tick, expected_holds, expected_schedules) =
        refold_sweep_index_at(db, state.through)?;
    v.holds_checked = expected_holds.len();
    v.schedules_checked = expected_schedules.len();

    if state.latest_corroborated_tick != expected_tick {
        v.drift.push(format!(
            "sweep index latest_corroborated_tick {:?} disagrees with journal refold {:?}",
            state.latest_corroborated_tick, expected_tick
        ));
    }

    let stored_hold_map: BTreeMap<VId, &IndexedHold> =
        stored_holds.iter().map(|h| (h.hold.vid, h)).collect();
    let expected_hold_map: BTreeMap<VId, &IndexedHold> =
        expected_holds.iter().map(|h| (h.hold.vid, h)).collect();
    for (vid, exp) in &expected_hold_map {
        match stored_hold_map.get(vid) {
            None => v.drift.push(format!(
                "sweep index omits unresolved timed hold {:032x} (deadline {} ns)",
                vid.0, exp.deadline_ns
            )),
            Some(got) if *got != *exp => v.drift.push(format!(
                "sweep index entry for hold {:032x} disagrees with journal refold",
                vid.0
            )),
            Some(_) => {}
        }
    }
    for vid in stored_hold_map.keys() {
        if !expected_hold_map.contains_key(vid) {
            v.drift.push(format!(
                "sweep index retains resolved or unknown hold {:032x}",
                vid.0
            ));
        }
    }
    if v.drift.is_empty() && stored_holds != expected_holds {
        v.drift
            .push("sweep index hold page ordering disagrees with journal refold".into());
    }

    let stored_sched_map: BTreeMap<VId, &crate::schedule::Schedule> =
        stored_schedules.iter().map(|s| (s.vid, s)).collect();
    let expected_sched_map: BTreeMap<VId, &crate::schedule::Schedule> =
        expected_schedules.iter().map(|s| (s.vid, s)).collect();
    for (vid, exp) in &expected_sched_map {
        match stored_sched_map.get(vid) {
            None => v.drift.push(format!(
                "sweep index omits unreversed schedule {:032x} (target {:032x})",
                vid.0, exp.target.vid.0
            )),
            Some(got) if *got != *exp => v.drift.push(format!(
                "sweep index entry for schedule {:032x} disagrees with journal refold",
                vid.0
            )),
            Some(_) => {}
        }
    }
    for vid in stored_sched_map.keys() {
        if !expected_sched_map.contains_key(vid) {
            v.drift.push(format!(
                "sweep index retains reversed or unknown schedule {:032x}",
                vid.0
            ));
        }
    }
    if v.drift.is_empty() && stored_schedules != expected_schedules {
        v.drift
            .push("sweep index schedule page ordering disagrees with journal refold".into());
    }

    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_and_cursor_scalars_round_trip_and_reject_bad_widths() {
        let t = Tick {
            observed_utc_ns: u64::MAX - 7,
            entry: VId(0x0123_4567_89ab_cdef_0011_2233_4455_6677),
        };
        let s = t.scalar().expect("scalar");
        assert_eq!(Tick::from_scalar(Some(&s)).expect("decode"), Some(t));
        assert_eq!(Tick::from_scalar(None).expect("absent"), None);
        let short = scalar_bytes("latest_tick", vec![0; 23]).expect("scalar");
        assert!(Tick::from_scalar(Some(&short)).is_err());
        assert!(Tick::from_scalar(Some(&CanonicalScalar::Int(1))).is_err());
        let c = Cursor {
            tick: VId(9),
            last_pending: VId(u128::MAX),
        };
        let s = c.scalar().expect("scalar");
        assert_eq!(Cursor::from_scalar(Some(&s)).expect("decode"), Some(c));
        let long = scalar_bytes("sweep_cursor", vec![0; 33]).expect("scalar");
        assert!(Cursor::from_scalar(Some(&long)).is_err());
    }

    /// The sweep's period law is the registered `Resolution(Expires)` rows:
    /// the embedded matrix admits every state but Future, and a planted
    /// matrix whose Locked row refuses refuses the sweep there (no bypass).
    #[test]
    fn the_sweep_obeys_the_registered_expires_rows() {
        use fa_time::PeriodState;
        let classes = fa_registry::EntryClasses::embedded().expect("classes");
        let cap = Capability::new(VId(1), Profile::System, &[Op::Post], VId(1)).expect("cap");
        let embedded = Admissibility::embedded(&classes).expect("matrix");
        for s in [
            PeriodState::Open,
            PeriodState::SoftClosed,
            PeriodState::Closed,
            PeriodState::Locked,
        ] {
            assert!(expires_admissible(&embedded, s, "P", &cap).is_ok(), "{s:?}");
        }
        let r = expires_admissible(&embedded, PeriodState::Future, "P", &cap).expect_err("Future");
        assert_eq!((r.code, r.exit), (code::PERIOD_LAW, exit::SAFETY));
        let text = include_str!("../../../registries/admissibility.toml");
        let locked = "state = \"Locked\"\ndecision = \"admit\"\nnote = \"a reservation release";
        assert_eq!(text.matches(locked).count(), 1, "the Locked Expires row");
        let planted = Admissibility::parse(
            &classes,
            &text.replace(
                locked,
                "state = \"Locked\"\ndecision = \"refuse\"\nnote = \"a reservation release",
            ),
        )
        .expect("planted matrix");
        let r = expires_admissible(&planted, PeriodState::Locked, "FY2026-P03", &cap)
            .expect_err("the row refuses");
        assert_eq!((r.code, r.exit), (code::PERIOD_LAW, exit::SAFETY));
        assert!(r.cite.contains("Resolution(Expires), Locked"), "{r}");
        assert!(expires_admissible(&planted, PeriodState::Closed, "P", &cap).is_ok());
    }

    #[test]
    fn utc_day_is_the_civil_day_of_the_instant() {
        assert_eq!(utc_day(0).expect("day"), DateDay(0));
        assert_eq!(utc_day(NS_PER_DAY - 1).expect("day"), DateDay(0));
        assert_eq!(utc_day(NS_PER_DAY).expect("day"), DateDay(1));
        assert_eq!(
            utc_day(u64::MAX).expect("day"),
            DateDay(i32::try_from(u64::MAX / NS_PER_DAY).expect("fits"))
        );
    }

    struct SweepTestEnv {
        runtime: asupersync::runtime::Runtime,
        root: asupersync::Cx,
        db: Database<fgdb::MemVfs>,
        book: BookContext,
        usd: fa_money::UnitId,
        cash: VId,
        rent: VId,
        evidence: Vec<fa_model::EvidenceRef>,
    }

    impl SweepTestEnv {
        fn new() -> Self {
            use asupersync::Budget;
            use asupersync::runtime::RuntimeBuilder;
            use fa_model::{SealKey, SymbolTable, account_vid};
            use fa_money::UnitRegistry;
            use fa_time::{FiscalCalendar, PeriodKind, PeriodTransition};
            use fgdb::DatabaseKeys;
            use fgdb_types::ids::DatabaseSecurityNamespaceId;

            let runtime = RuntimeBuilder::new().build().expect("runtime");
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [0x5a; 32],
                DatabaseSecurityNamespaceId([0x5b; 32]),
                [0x5c; 32],
            );
            let mut db = runtime
                .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
                .expect("open");
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").expect("USD");
            let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("calendar");
            let book_id = Id128([9; 16]);
            let spec = crate::genesis::BookSpec {
                book_id,
                name: "Sweep Test Co".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: Some(crate::genesis::TimeZonePolicy::Utc),
                entities: Vec::new(),
                opening_date: None,
            };
            let symbols = SymbolTable::compiled();
            runtime
                .block_on(async {
                    crate::genesis::create_book(&mut db, &ctx, &spec, &units, &symbols).await
                })
                .expect("create_book");
            let book = BookContext {
                book_id,
                calendar,
                units,
                seal_key: SealKey([0x11; 32]),
                symbols,
            };
            let principal = VId(7);
            let chart = vec![
                crate::genesis::AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: 1,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                crate::genesis::AccountSpec {
                    code: "6000".into(),
                    name: "Rent".into(),
                    account_type: 5,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
            ];
            let day = DateDay::from_ymd(2026, 3, 15).expect("day");
            let schema_cap = Capability::embedded(principal, &["schema_change"]).expect("cap");
            runtime
                .block_on(async {
                    crate::genesis::install_chart(
                        &mut db,
                        &ctx,
                        &book,
                        &chart,
                        principal,
                        day,
                        b"chart-1",
                        Erasable::seal(
                            &"chart".to_string(),
                            None,
                            &book.seal_key,
                            [5; 32],
                            [6; 24],
                        ),
                        &schema_cap,
                    )
                    .await
                })
                .expect("install_chart")
                .expect("admitted");
            let (_, periods) = runtime
                .block_on(async {
                    crate::genesis::create_periods(
                        &mut db,
                        &ctx,
                        &book,
                        2026,
                        principal,
                        Erasable::seal(
                            &"periods".to_string(),
                            None,
                            &book.seal_key,
                            [1; 32],
                            [2; 24],
                        ),
                        &schema_cap,
                    )
                    .await
                })
                .expect("create_periods")
                .expect("admitted");
            let march = periods
                .iter()
                .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
                .expect("march")
                .code
                .clone();
            let doc = crate::evidence::Document {
                book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: principal,
                bytes: b"INVOICE 2026-0315 Sweep Test Co fixture source document".to_vec(),
            };
            runtime
                .block_on(async { crate::evidence::add_document(&mut db, &ctx, &book, &doc).await })
                .expect("add_document")
                .expect("admitted");
            let evidence = vec![doc.evidence_ref(1)];
            let open_cap = Capability::embedded(principal, &["close"]).expect("cap");
            runtime
                .block_on(async {
                    crate::period::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        &march,
                        PeriodTransition::Open,
                        principal,
                        1,
                        b"open-march",
                        Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [4; 24]),
                        &open_cap,
                        &[],
                    )
                    .await
                })
                .expect("open")
                .expect("admitted");

            Self {
                runtime,
                root,
                db,
                book,
                usd,
                cash: account_vid(book_id, "1000"),
                rent: account_vid(book_id, "6000"),
                evidence,
            }
        }

        fn ctx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        fn seal(&self, s: &str) -> Erasable<String> {
            Erasable::seal(
                &s.to_string(),
                None,
                &self.book.seal_key,
                [0x22; 32],
                [0x33; 24],
            )
        }

        fn record_tick_at(&mut self, ns: u64, key: &[u8]) -> Ticked {
            let principal = VId(7);
            let cap = Capability::embedded(principal, &["witness"]).expect("witness cap");
            let req = TickRequest {
                observed_utc_ns: ns,
                source: SOURCE_DAEMON_CLOCK,
                monotonic_ok: true,
                principal_ref: principal,
                capability: cap,
                idempotency_key: key.to_vec(),
                description: self.seal("tick"),
            };
            let ctx = self.ctx();
            self.runtime
                .block_on(record_tick(&mut self.db, &ctx, &self.book, req))
                .expect("kernel")
                .expect("tick recorded")
        }

        fn post_timed_hold(&mut self, timeout_ns: u64, key: &[u8]) -> EntryRef {
            self.post_timed_hold_with_pairs(timeout_ns, key, 1)
        }

        fn post_timed_hold_with_pairs(
            &mut self,
            timeout_ns: u64,
            key: &[u8],
            pairs: usize,
        ) -> EntryRef {
            use fa_model::LegPayload;
            use fa_money::Amount;
            let principal = VId(7);
            let legs = (0..pairs)
                .flat_map(|_| {
                    [
                        LegPayload::simple(Side::Debit, self.rent, Amount::new(self.usd, 1_000)),
                        LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, 1_000)),
                    ]
                })
                .collect::<Vec<_>>();
            let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("totals");
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::PENDING,
                effective_date: DateDay::from_ymd(2026, 3, 15).expect("day"),
                document_date: None,
                description: self.seal("timed hold"),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: self.evidence.clone(),
                supersession: Vec::new(),
                pending: Some(Pending {
                    timeout_ns: Some(timeout_ns),
                    resolution_of: None,
                    disposition: None,
                }),
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let cap = Capability::embedded(principal, &["post"]).expect("post cap");
            let req = crate::post::PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap,
            };
            let ctx = self.ctx();
            match self
                .runtime
                .block_on(crate::post::post(&mut self.db, &ctx, &self.book, req))
                .expect("kernel")
                .expect("posted")
            {
                Posted::Committed { entry_ref, .. } | Posted::AlreadyRecorded { entry_ref, .. } => {
                    entry_ref
                }
            }
        }

        fn bulk_append_unrelated_originals(&mut self, count: usize) {
            use fa_model::LegPayload;
            use fa_money::Amount;
            let principal = VId(7);
            let legs = vec![
                LegPayload::simple(Side::Debit, self.rent, Amount::new(self.usd, 100)),
                LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, 100)),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("totals");
            let template_proposal = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: DateDay::from_ymd(2026, 3, 15).expect("day"),
                document_date: None,
                description: self.seal("unrelated original"),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: b"bulk-template".to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: self.evidence.clone(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let template_entry = template_proposal.seal(Vec::new(), None).expect("seal");
            let mirrors = entry_mirrors(&template_entry).expect("mirrors");
            let ctx = self.ctx();
            // One commit is one Chronicle capsule, and a V1 capsule carries at
            // most one RFC 6330 source block of protected bytes (~14.4 MB);
            // 10,000 entry mirrors per batch outgrew it as the mirror gained
            // properties, so the substrate refused the commit.
            let chunk_size = 1_000;
            for chunk_start in (0..count).step_by(chunk_size) {
                let chunk_end = (chunk_start + chunk_size).min(count);
                let mut batch = WriteBatch::new(relation::IN_BOOK);
                for idx in chunk_start..chunk_end {
                    let vid = VId(0x9000_0000_0000_0000_u128 + idx as u128);
                    batch.create_vertex(vid, vec![label::ENTRY], mirrors.clone());
                }
                self.runtime
                    .block_on(self.db.write(&ctx.commit(), batch))
                    .expect("bulk write");
            }
        }
    }

    const DAY: u64 = NS_PER_DAY;

    fn person() -> Capability {
        Capability::embedded(VId(7), &["witness"]).unwrap()
    }

    impl SweepTestEnv {
        /// One tick from `source`, corroborated by its own host's timer.
        fn tick_from(
            &mut self,
            source: u8,
            ns: u64,
            key: &[u8],
            capability: Capability,
        ) -> Result<Ticked, Refusal> {
            let req = TickRequest {
                observed_utc_ns: ns,
                source,
                monotonic_ok: true,
                principal_ref: capability.holder(),
                capability,
                idempotency_key: key.to_vec(),
                description: self.seal("tick"),
            };
            let ctx = self.ctx();
            self.runtime
                .block_on(record_tick(&mut self.db, &ctx, &self.book, req))
                .expect("kernel")
        }

        fn confirm(&mut self, ns: u64, key: &[u8]) -> Result<Ticked, Refusal> {
            self.tick_from(SOURCE_CONFIRMED_CLOCK, ns, key, person())
        }

        /// How many holds one expiry sweep releases, or its refusal code.
        fn expire(&mut self) -> Result<usize, &'static str> {
            let system = crate::rows::system_principal(self.book.book_id);
            let request = SweepRequest {
                principal_ref: system,
                capability: Capability::new(system, Profile::System, &[Op::Post], VId(7)).unwrap(),
                max_batch: 64,
            };
            let ctx = self.ctx();
            let seal_key = self.book.seal_key.clone();
            let mut describe = |text: &str| {
                Ok(Erasable::seal(
                    &text.to_string(),
                    None,
                    &seal_key,
                    [0x22; 32],
                    [0x33; 24],
                ))
            };
            self.runtime
                .block_on(sweep_batch(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    &request,
                    &mut describe,
                ))
                .expect("kernel")
                .map(|batch| batch.map_or(0, |batch| batch.expired.len()))
                .map_err(|refusal| refusal.code)
        }

        fn baseline(&self) -> Option<Tick> {
            latest_corroborated_tick(&self.db, None).unwrap()
        }
    }

    /// fa-r8zg.56: a book left alone for 400 days could never get a
    /// corroborated tick again. The first reading reveals the gap, and only a
    /// person's second one ends it; from there the clock runs as before.
    #[test]
    fn a_gap_longer_than_the_skew_limit_needs_a_confirmed_second_tick() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        let before = env.record_tick_at(t0, b"last-year").tick;
        env.post_timed_hold(DAY, b"held-over-the-gap");

        let late = t0 + 400 * DAY;
        let first = env.record_tick_at(late, b"first-reading").tick;
        let gap = clock_gap(&env.db, None).unwrap().expect("a clock gap");
        eprintln!(
            "previous anchor {} ns, new tick {} ns, gap {} days, stopped",
            gap.corroborated.observed_utc_ns,
            gap.latest.observed_utc_ns,
            gap.days()
        );
        assert_eq!((gap.corroborated, gap.latest), (before, first));
        assert_eq!(gap.days(), 400);
        assert_eq!(env.expire(), Err(code::CLOCK_GAP));

        // No later reading ends it by itself, a command's no more than the
        // daemon's.
        env.record_tick_at(late + 1, b"second-reading");
        let command = env
            .tick_from(SOURCE_COMMAND_CLOCK, late + 2, b"command", person())
            .unwrap()
            .tick;
        assert_eq!(env.baseline(), Some(before));
        assert_eq!(env.expire(), Err(code::CLOCK_GAP));

        // Planted: nobody but a person confirms, and only with a reading
        // that follows the latest one within the limit. Nothing is written.
        let head = env.db.frontier().unwrap();
        let system = crate::rows::system_principal(env.book.book_id);
        let agent = person()
            .with_operator_kind(fa_policy::OperatorKind::Agent)
            .unwrap();
        for capability in [
            Capability::new(system, Profile::System, &[Op::Witness], VId(7)).unwrap(),
            agent,
        ] {
            let refusal = env
                .tick_from(SOURCE_CONFIRMED_CLOCK, late + 3, b"nobody", capability)
                .unwrap_err();
            assert_eq!(
                (refusal.code, refusal.exit),
                (code::CAPABILITY, exit::SAFETY),
                "{refusal}"
            );
        }
        for ns in [
            before.observed_utc_ns + 1,
            command.observed_utc_ns,
            command.observed_utc_ns + MAX_CLOCK_SKEW_NS + 1,
        ] {
            let refusal = env.confirm(ns, b"wrong-reading").unwrap_err();
            assert_eq!(refusal.code, code::NO_CLOCK_GAP, "{refusal}");
        }
        assert_eq!(env.db.frontier().unwrap(), head);
        assert_eq!(env.expire(), Err(code::CLOCK_GAP));

        let confirmed = env.confirm(late + 3, b"it-was-a-year").unwrap();
        assert_eq!(env.baseline(), Some(confirmed.tick));
        assert_eq!(clock_gap(&env.db, None).unwrap(), None);
        assert_eq!(env.expire(), Ok(1));
        assert_eq!(env.expire(), Ok(0));

        // Repeating the request is its recorded outcome; there is no gap
        // left for another; ordinary ticks corroborate themselves again.
        let again = env.confirm(late + 3, b"it-was-a-year").unwrap();
        assert!(again.already_recorded);
        assert_eq!(again.tick, confirmed.tick);
        let refusal = env.confirm(late + 4, b"once-more").unwrap_err();
        assert_eq!(refusal.code, code::NO_CLOCK_GAP, "{refusal}");
        let next = env.record_tick_at(late + DAY, b"next-day").tick;
        assert_eq!(env.baseline(), Some(next));
    }

    /// fa-r8zg.56, planted: a host whose clock is years ahead agrees with
    /// itself every time it is read. Its readings move nothing, and the
    /// first honest one afterwards counts at once (fa-psz).
    #[test]
    fn two_agreeing_far_future_ticks_without_confirmation_move_nothing() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        let honest = env.record_tick_at(t0, b"honest").tick;
        env.post_timed_hold(2 * DAY, b"must-not-expire-early");
        let ahead = t0 + 3_000 * DAY;
        for (step, key) in [b"ahead-1", b"ahead-2"].into_iter().enumerate() {
            env.record_tick_at(ahead + step as u64, key);
            assert_eq!(env.baseline(), Some(honest));
            assert_eq!(env.expire(), Err(code::CLOCK_GAP));
        }
        let corrected = env.record_tick_at(t0 + DAY, b"clock-corrected").tick;
        assert_eq!(env.baseline(), Some(corrected));
        assert_eq!(clock_gap(&env.db, None).unwrap(), None);
        assert_eq!(env.expire(), Ok(0), "the hold has a day left");
        env.record_tick_at(t0 + 2 * DAY, b"its-deadline");
        assert_eq!(env.expire(), Ok(1));
    }

    #[test]
    fn a_changed_tick_mirror_cannot_expire_a_hold_early() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        let observed = env.record_tick_at(t0, b"observed").tick;
        let hold = env.post_timed_hold(100, b"future-hold");
        let clean = env.db.frontier().unwrap();
        assert!(due_holds(&env.db, None).unwrap().is_empty());

        let mut change = WriteBatch::new(relation::IN_BOOK);
        let early = Tick {
            observed_utc_ns: t0 + 101,
            ..observed
        };
        change.set_vertex_property(
            book_root(),
            property::LATEST_TICK,
            Some(early.scalar().unwrap()),
        );
        let ctx = env.ctx();
        let changed = env
            .runtime
            .block_on(env.db.write(&ctx.commit(), change))
            .unwrap();
        let system = crate::rows::system_principal(env.book.book_id);
        let request = SweepRequest {
            principal_ref: system,
            capability: Capability::new(system, Profile::System, &[Op::Post], VId(7)).unwrap(),
            max_batch: 1,
        };
        let error = env
            .runtime
            .block_on(sweep_batch(
                &mut env.db,
                &ctx,
                &env.book,
                &request,
                &mut |_| panic!("no expiry description before validating the tick"),
            ))
            .unwrap_err();
        assert!(
            matches!(error, KernelError::Corrupt(ref message) if message.contains("latest tick mirror")),
            "{error:?}"
        );
        assert!(env.db.vertex(resolution_vid(hold.vid)).unwrap().is_none());
        assert_eq!(env.db.frontier().unwrap(), changed);
        assert_eq!(
            latest_corroborated_tick(&env.db, Some(clean)).unwrap(),
            Some(observed)
        );
    }

    #[test]
    fn an_indexed_tick_must_match_the_journal_before_it_can_supply_a_deadline() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        let observed = env.record_tick_at(t0, b"clock-anchor");
        // Beyond the skew bound, the second observation is committed as
        // uncorroborated. The legitimate previous tick must supply the anchor.
        env.record_tick_at(t0 + MAX_CLOCK_SKEW_NS + 1, b"clock-jump");
        let ctx = env.ctx();
        let state = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        let anchor = (observed.recorded_at, observed.tick);
        assert_eq!(state.latest_corroborated_tick, Some(anchor));
        assert_eq!(
            indexed_latest_corroborated_tick(&env.db).unwrap(),
            Some(observed.tick)
        );

        let forged = Tick {
            observed_utc_ns: t0 + 2,
            ..observed.tick
        };
        for cached in [
            Some((anchor.0, forged)),
            Some((CommitSeq::ORIGIN, anchor.1)),
            None,
        ] {
            let root = env.db.vertex(sweep_index_vid()).unwrap().unwrap();
            let (_, batch) = stage_sweep_index_write(
                env.book.book_id,
                state.through,
                cached,
                Vec::new(),
                Vec::new(),
                0,
                0,
                None,
                prop(&root, property::FA_PAYLOAD).cloned(),
            )
            .unwrap();
            env.runtime
                .block_on(env.db.write(&ctx.commit(), batch))
                .unwrap();
            assert_eq!(indexed_latest_corroborated_tick(&env.db).unwrap(), None);
            assert_eq!(
                latest_corroborated_tick(&env.db, None).unwrap(),
                Some(observed.tick)
            );
        }
    }

    #[test]
    fn fragmented_hold_expires_and_scheduled_reversal_preserves_all_legs() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        let first_tick = env.record_tick_at(t0, b"large-tick-0");
        let before = env.db.frontier().unwrap();
        let hold = env.post_timed_hold_with_pairs(1, b"large-hold", 256);
        let row = env.db.vertex(hold.vid).unwrap().unwrap();
        let original = crate::entry_storage::decode_at(&env.db, &row, row.created_at).unwrap();
        assert_eq!(original.entry_ref(row.vid), hold);
        assert!(original.encode().unwrap().len() > 16_384);
        assert!(crate::entry_storage::is_stored_entry_payload(
            &bytes(&row, property::FA_PAYLOAD, "large root").unwrap()
        ));
        let tail = fold_sweep_delta_tail(&env.db, before, Some((before, first_tick.tick)))
            .unwrap()
            .unwrap();
        assert_eq!(tail.added_holds.get(&hold.vid).unwrap().hold, hold);

        env.record_tick_at(t0 + 1, b"large-tick-1");
        assert_eq!(due_holds(&env.db, None).unwrap()[0].hold, hold);
        let ctx = env.ctx();
        let system = crate::rows::system_principal(env.book.book_id);
        let request = SweepRequest {
            principal_ref: system,
            capability: Capability::new(system, Profile::System, &[Op::Post], VId(7)).unwrap(),
            max_batch: 64,
        };
        let seal_key = env.book.seal_key.clone();
        let mut describe = |text: &str| {
            Ok(Erasable::seal(
                &text.to_string(),
                None,
                &seal_key,
                [0x22; 32],
                [0x33; 24],
            ))
        };
        let expired = env
            .runtime
            .block_on(sweep_batch(
                &mut env.db,
                &ctx,
                &env.book,
                &request,
                &mut describe,
            ))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(expired.expired.len(), 1);
        assert_eq!(expired.expired[0].0, hold);
        assert!(due_holds(&env.db, None).unwrap().is_empty());

        // The automatic reversal is another full 512-leg Entry. Its root,
        // fragments, leg projections and cursor must publish atomically.
        let mut proposal = original.proposal;
        proposal.class = EntryClass::ADJUSTING;
        proposal.pending = None;
        proposal.idempotency_key = b"large-scheduled-adjustment".to_vec();
        let proposal =
            crate::schedule::with_auto_reverse(proposal, DateDay::from_ymd(2026, 3, 16).unwrap());
        let posted = env
            .runtime
            .block_on(crate::post::post(
                &mut env.db,
                &ctx,
                &env.book,
                crate::post::PostRequest {
                    capability: Capability::embedded(proposal.principal_ref, &["post"]).unwrap(),
                    proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();
        let target = match posted {
            Posted::Committed { entry_ref, .. } | Posted::AlreadyRecorded { entry_ref, .. } => {
                entry_ref
            }
        };
        env.record_tick_at(t0 + 2 * NS_PER_DAY, b"large-tick-2");
        let reversed = env
            .runtime
            .block_on(crate::schedule::sweep_reversals_batch(
                &mut env.db,
                &ctx,
                &env.book,
                &request,
                &mut describe,
            ))
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(reversed.blocked.is_empty(), "{:?}", reversed.blocked);
        assert_eq!(reversed.minted.len(), 1);
        assert_eq!(reversed.minted[0].0, target);
        let reversal = reversed.minted[0].1;
        let recorded_at = reversed
            .recorded_at
            .expect("minted reversal batch committed");
        assert!(reversed.cursor_entry.is_some());
        let root = env.db.vertex(reversal.vid).unwrap().unwrap();
        assert_eq!(root.created_at, recorded_at);
        let canonical = crate::entry_storage::decode_at(&env.db, &root, recorded_at).unwrap();
        assert_eq!(canonical.entry_ref(root.vid), reversal);
        assert_eq!(canonical.proposal.legs.len(), 512);
        assert!(crate::entry_storage::is_stored_entry_payload(
            &bytes(&root, property::FA_PAYLOAD, "reversal root").unwrap()
        ));
        assert!(
            crate::schedule::verify_schedules(&env.db, &env.book)
                .unwrap()
                .is_green()
        );

        // A changed fragment must invalidate the incremental shortcut and be
        // refused by canonical reassembly; it cannot become a new source.
        let before_tamper = env.db.frontier().unwrap();
        let fragment = env
            .db
            .vertices()
            .unwrap()
            .into_iter()
            .find(|row| row.labels == vec![label::ENTRY_FRAGMENT] && row.created_at == recorded_at)
            .unwrap();
        let mut changed = bytes(&fragment, property::FA_PAYLOAD, "fragment").unwrap();
        changed[0] ^= 1;
        let mut tamper = WriteBatch::new(relation::HAS_LEG);
        tamper.set_vertex_property(
            fragment.vid,
            property::FA_PAYLOAD,
            Some(scalar_bytes("changed fragment", changed).unwrap()),
        );
        env.runtime
            .block_on(env.db.write(&ctx.commit(), tamper))
            .unwrap();
        assert!(
            fold_sweep_delta_tail(&env.db, before_tamper, None)
                .unwrap()
                .is_none()
        );
        assert!(
            crate::entry_storage::decode_at(&env.db, &root, env.db.frontier().unwrap()).is_err()
        );
    }

    /// Count the actual native writes made by an index publication, rather
    /// than an estimate derived from the page metadata it intended to write.
    fn index_vertices_written_since(db: &Database<fgdb::MemVfs>, from: CommitSeq) -> BTreeSet<VId> {
        use fgdb_delta_types::ElementId;
        let mut written = BTreeSet::new();
        for batch in db.delta_since(from).expect("retained index publication") {
            for coordinate in batch.coordinate_entries() {
                for row in &coordinate.rows {
                    match row {
                        DeltaRow::CreateVertex { vid, .. }
                        | DeltaRow::DeleteVertex { vid, .. }
                        | DeltaRow::LabelMembership { vid, .. }
                        | DeltaRow::Property {
                            elem: ElementId::Vertex(vid),
                            ..
                        } => {
                            written.insert(*vid);
                        }
                        other => panic!("unexpected index publication row: {other:?}"),
                    }
                }
            }
        }
        written
    }

    fn staged_index_write_sizes(env: &SweepTestEnv, previous: &SweepIndexState) -> (usize, usize) {
        // Reuse has the same checked-page precondition as the production
        // advance. Compare actual pending WriteBatch rows BEFORE the native
        // engine removes no-op writes, not just the normalized journal delta.
        for meta in &previous.hold_pages {
            assert!(
                read_hold_page_checked(&env.db, env.book.book_id, meta)
                    .unwrap()
                    .is_some()
            );
        }
        for meta in &previous.schedule_pages {
            assert!(
                read_schedule_page_checked(&env.db, env.book.book_id, meta)
                    .unwrap()
                    .is_some()
            );
        }
        let basis = env.db.frontier().unwrap();
        let (tick, holds, schedules) = refold_sweep_index_at(&env.db, basis).unwrap();
        let root = env.db.vertex(sweep_index_vid()).unwrap().unwrap();
        let expected = prop(&root, property::FA_PAYLOAD).cloned();
        let (rewritten, full) = stage_sweep_index_write(
            env.book.book_id,
            basis,
            tick,
            holds.clone(),
            schedules.clone(),
            previous.hold_pages.len(),
            previous.schedule_pages.len(),
            None,
            expected.clone(),
        )
        .unwrap();
        let (reused, changed) = stage_sweep_index_write(
            env.book.book_id,
            basis,
            tick,
            holds,
            schedules,
            previous.hold_pages.len(),
            previous.schedule_pages.len(),
            Some(previous),
            expected,
        )
        .unwrap();
        assert_eq!(
            rewritten, reused,
            "publication selects identical index contents"
        );
        (full.len(), changed.len())
    }

    #[test]
    fn idle_sweep_index_advance_preserves_head_until_sweep_inputs_change() {
        let mut env = SweepTestEnv::new();
        let t0 = 1_773_532_800_000_000_000_u64;
        env.record_tick_at(t0, b"idle-index-tick");
        let ctx = env.ctx();
        let advance = |env: &mut SweepTestEnv| {
            env.runtime
                .block_on(advance_sweep_index_report(&mut env.db, &ctx, &env.book))
                .unwrap()
        };
        let initial = advance(&mut env);
        let head = env.db.frontier().unwrap();
        assert_eq!(head.0, initial.state.through.0 + 1);
        assert!(initial.rebuilt);
        for _ in 0..2 {
            let idle = advance(&mut env);
            assert!(!idle.rebuilt);
            assert_eq!(env.db.frontier().unwrap(), head);
            assert_eq!(idle.state, initial.state);
        }

        let hold = env.post_timed_hold(10, b"idle-index-hold");
        let tick = env.record_tick_at(t0 + 10, b"idle-index-next-tick");
        let source = env.db.frontier().unwrap();
        let advanced = advance(&mut env);
        assert!(!advanced.rebuilt);
        assert_eq!(advanced.state.through, source);
        assert_eq!(
            advanced.state.latest_corroborated_tick,
            Some((source, tick.tick))
        );
        let Some((due, witness)) = indexed_due_holds(&env.db, tick.tick).unwrap() else {
            panic!("advanced index must serve the newly due hold");
        };
        assert!(witness.used_index);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].hold, hold);
        let head = env.db.frontier().unwrap();
        assert_eq!(advance(&mut env).state, advanced.state);
        assert_eq!(env.db.frontier().unwrap(), head);
        assert!(verify_sweep_index(&env.db, &env.book).unwrap().is_green());
    }

    #[test]
    fn sweep_index_publishes_only_changed_pages_and_retires_empty_tail_pages() {
        let t0 = 1_773_532_800_000_000_000_u64;
        let mut env = SweepTestEnv::new();
        env.record_tick_at(t0, b"tick-0");
        let template = env.post_timed_hold(60_000_000_000, b"hold-0");
        for i in 1..=SWEEP_INDEX_PAGE_SIZE {
            env.post_timed_hold(60_000_000_000 + i as u64, format!("hold-{i}").as_bytes());
        }

        // A lawful scheduled adjustment exercises reuse of the other page
        // family in the same index. Its reversal date is still in the future.
        let row = env.db.vertex(template.vid).unwrap().unwrap();
        let mut proposal = decode_entry(&row).unwrap().proposal;
        proposal.class = EntryClass::ADJUSTING;
        proposal.pending = None;
        proposal.idempotency_key = b"scheduled-adjustment".to_vec();
        let proposal =
            crate::schedule::with_auto_reverse(proposal, DateDay::from_ymd(2026, 4, 1).unwrap());
        let request = crate::post::PostRequest {
            capability: Capability::embedded(proposal.principal_ref, &["post"]).unwrap(),
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
        };
        let ctx = env.ctx();
        env.runtime
            .block_on(crate::post::post(&mut env.db, &ctx, &env.book, request))
            .unwrap()
            .unwrap();
        let initial = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        assert_eq!(initial.hold_pages.len(), 2);
        assert_eq!(initial.schedule_pages.len(), 1);

        env.record_tick_at(t0 + 1, b"tick-1");
        let (full, changed) = staged_index_write_sizes(&env, &initial);
        assert_eq!(
            changed, 5,
            "only the root's five native operations are staged"
        );
        assert!(
            full > changed,
            "reusing pages must avoid real pre-normalization work"
        );
        let before = env.db.frontier().unwrap();
        let after_tick = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        assert_eq!(after_tick.through, before);
        assert_eq!(after_tick.hold_pages, initial.hold_pages);
        assert_eq!(after_tick.schedule_pages, initial.schedule_pages);
        assert_eq!(
            index_vertices_written_since(&env.db, before),
            BTreeSet::from([sweep_index_vid()]),
            "a tick advances only the root, not every pending-work page"
        );

        // Appending after the existing deadlines changes only the last hold
        // page; the full first page and the reversal page remain untouched.
        env.post_timed_hold(120_000_000_000, b"last-hold");
        let (full, changed) = staged_index_write_sizes(&env, &after_tick);
        assert_eq!(
            changed, 10,
            "only the root and changed tail page are staged"
        );
        assert!(full > changed);
        let before = env.db.frontier().unwrap();
        let appended = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        assert_eq!(appended.hold_pages[0], initial.hold_pages[0]);
        assert_eq!(
            index_vertices_written_since(&env.db, before),
            BTreeSet::from([sweep_index_vid(), sweep_index_page_vid(SWEEP_EXPIRY, 1)])
        );
        assert!(verify_sweep_index(&env.db, &env.book).unwrap().is_green());

        env.record_tick_at(t0 + 180_000_000_000, b"tick-due");
        let system = crate::rows::system_principal(env.book.book_id);
        let request = SweepRequest {
            principal_ref: system,
            capability: Capability::new(system, Profile::System, &[Op::Post], VId(7)).unwrap(),
            max_batch: 128,
        };
        let key = env.book.seal_key.clone();
        let mut describe = |s: &str| {
            Ok(Erasable::seal(
                &s.to_owned(),
                None,
                &key,
                [0x22; 32],
                [0x33; 24],
            ))
        };
        let expired = env
            .runtime
            .block_on(sweep_batch(
                &mut env.db,
                &ctx,
                &env.book,
                &request,
                &mut describe,
            ))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(expired.expired.len(), SWEEP_INDEX_PAGE_SIZE + 2);
        let (full, changed) = staged_index_write_sizes(&env, &appended);
        assert!(
            full > changed,
            "retirement still avoids rewriting the surviving schedule page"
        );
        let before = env.db.frontier().unwrap();
        let empty = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        assert!(empty.hold_pages.is_empty());
        assert_eq!(empty.schedule_pages, initial.schedule_pages);
        assert_eq!(
            index_vertices_written_since(&env.db, before),
            BTreeSet::from([
                sweep_index_vid(),
                sweep_index_page_vid(SWEEP_EXPIRY, 0),
                sweep_index_page_vid(SWEEP_EXPIRY, 1),
            ]),
            "removed hold pages are retired while unchanged schedules survive"
        );
        assert!(verify_sweep_index(&env.db, &env.book).unwrap().is_green());
    }

    #[test]
    fn sweep_index_repairs_corrupt_bytes_even_when_page_metadata_is_unchanged() {
        let mut env = SweepTestEnv::new();
        env.record_tick_at(1_773_532_800_000_000_000, b"tick-0");
        env.post_timed_hold(60_000_000_000, b"hold");
        let ctx = env.ctx();
        let initial = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        let page = sweep_index_page_vid(SWEEP_EXPIRY, 0);
        let row = env.db.vertex(page).unwrap().unwrap();
        let mut payload = bytes(&row, property::FA_PAYLOAD, "page").unwrap();
        let last = payload.len() - 1;
        payload[last] ^= 1;
        let mut tamper = WriteBatch::new(relation::IN_BOOK);
        tamper.set_vertex_property(
            page,
            property::FA_PAYLOAD,
            Some(scalar_bytes("tampered page", payload).unwrap()),
        );
        env.runtime
            .block_on(env.db.write(&ctx.commit(), tamper))
            .unwrap();
        assert!(!verify_sweep_index(&env.db, &env.book).unwrap().is_green());
        let before = env.db.frontier().unwrap();
        let repaired = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .unwrap();
        assert_eq!(repaired.hold_pages, initial.hold_pages);
        assert_eq!(
            index_vertices_written_since(&env.db, before),
            BTreeSet::from([sweep_index_vid(), page]),
            "equal expected digests cannot justify retaining corrupted bytes"
        );
        assert!(verify_sweep_index(&env.db, &env.book).unwrap().is_green());
    }

    #[test]
    fn cycle_reads_are_independent_of_unrelated_history() {
        let t0 = 1_773_532_800_000_000_000_u64;
        let t1 = t0 + 120_000_000_000;

        // Baseline book: 3 due holds, 70 future holds (spanning 2 index pages), 0 unrelated entries.
        let mut small = SweepTestEnv::new();
        small.record_tick_at(t0, b"tick-0");
        for i in 0..3 {
            small.post_timed_hold(60_000_000_000, format!("due-{i}").as_bytes());
        }
        for i in 0..70 {
            small.post_timed_hold(86_400_000_000_000, format!("future-{i}").as_bytes());
        }
        let ctx_small = small.ctx();
        let small_state = small
            .runtime
            .block_on(advance_sweep_index(&mut small.db, &ctx_small, &small.book))
            .expect("advance_sweep_index");
        assert_eq!(small_state.hold_pages.len(), 2);
        small.record_tick_at(t1, b"tick-1");

        let system = crate::rows::system_principal(small.book.book_id);
        let sys_cap = Capability::new(system, Profile::System, &[Op::Post], VId(7)).expect("cap");
        let req = SweepRequest {
            principal_ref: system,
            capability: sys_cap.clone(),
            max_batch: 64,
        };
        let small_seal_key = small.book.seal_key.clone();
        let mut describe_small = |s: &str| {
            Ok(Erasable::seal(
                &s.to_string(),
                None,
                &small_seal_key,
                [0x22; 32],
                [0x33; 24],
            ))
        };
        let (small_batch, small_witness) = small
            .runtime
            .block_on(sweep_batch_with_witness(
                &mut small.db,
                &ctx_small,
                &small.book,
                &req,
                &mut describe_small,
            ))
            .expect("kernel")
            .expect("sweep_batch");
        let small_batch = small_batch.expect("3 due holds expired");
        assert_eq!(small_batch.expired.len(), 3);
        assert_eq!(small_batch.remaining_due, 0);
        assert!(small_witness.used_index);
        // Page 0 contains the 3 due holds; Page 1 has min_key = t0 + 24h > t1 so it is skipped!
        assert_eq!(small_witness.pages_read, 1);
        assert_eq!(small_witness.candidates_read, 3);
        assert_eq!(small_witness.unrelated_entries_decoded, 0);

        // Large book: 3 due holds, 70 future holds, and 100,000 unrelated Original entries!
        let mut large = SweepTestEnv::new();
        large.record_tick_at(t0, b"tick-0");
        for i in 0..3 {
            large.post_timed_hold(60_000_000_000, format!("due-{i}").as_bytes());
        }
        for i in 0..70 {
            large.post_timed_hold(86_400_000_000_000, format!("future-{i}").as_bytes());
        }
        large.bulk_append_unrelated_originals(100_000);
        let ctx_large = large.ctx();
        let large_state = large
            .runtime
            .block_on(advance_sweep_index(&mut large.db, &ctx_large, &large.book))
            .expect("advance_sweep_index on 100k book");
        assert_eq!(large_state.hold_pages.len(), 2);
        large.record_tick_at(t1, b"tick-1");

        let large_seal_key = large.book.seal_key.clone();
        let mut describe_large = |s: &str| {
            Ok(Erasable::seal(
                &s.to_string(),
                None,
                &large_seal_key,
                [0x22; 32],
                [0x33; 24],
            ))
        };
        let (large_batch, large_witness) = large
            .runtime
            .block_on(sweep_batch_with_witness(
                &mut large.db,
                &ctx_large,
                &large.book,
                &req,
                &mut describe_large,
            ))
            .expect("kernel")
            .expect("sweep_batch");
        let large_batch = large_batch.expect("3 due holds expired");
        assert_eq!(large_batch.expired.len(), 3);
        assert_eq!(large_batch.remaining_due, 0);
        assert!(large_witness.used_index);
        assert_eq!(large_witness.pages_read, 1);
        assert_eq!(large_witness.candidates_read, 3);
        assert_eq!(large_witness.unrelated_entries_decoded, 0);
        // Exact O(due + page) independence: 100,000 unrelated entries add 0 substrate reads.
        assert_eq!(
            large_witness.substrate_rows_read,
            small_witness.substrate_rows_read
        );
        assert!(large_witness.substrate_rows_read <= 32);
    }

    #[test]
    fn index_drift_detected_by_refold() {
        let t0 = 1_773_532_800_000_000_000_u64;
        let mut env = SweepTestEnv::new();
        env.record_tick_at(t0, b"tick-0");
        let h1 = env.post_timed_hold(60_000_000_000, b"hold-1");
        let h2 = env.post_timed_hold(90_000_000_000, b"hold-2");
        let ctx = env.ctx();
        let clean_state = env
            .runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .expect("advance_sweep_index");
        let verified = verify_sweep_index(&env.db, &env.book).expect("verify_sweep_index");
        assert!(verified.is_green(), "{verified:?}");
        assert_eq!(verified.holds_checked, 2);

        // Drift 1: Coherently re-checksummed index missing due hold h2.
        let page0_row = env
            .db
            .vertex(sweep_index_page_vid(SWEEP_EXPIRY, 0))
            .expect("read")
            .expect("page 0");
        let page0_bytes = bytes(&page0_row, property::FA_PAYLOAD, "page0").expect("page0 payload");
        let mut holds = decode_hold_page(&page0_bytes).expect("decode page0");
        assert_eq!(holds.len(), 2);
        holds.retain(|h| h.hold.vid != h2.vid);
        let root_row = env
            .db
            .vertex(sweep_index_vid())
            .expect("read")
            .expect("root");
        let expected_root = prop(&root_row, property::FA_PAYLOAD).cloned();
        let (_, missing_batch) = stage_sweep_index_write(
            env.book.book_id,
            clean_state.through,
            clean_state.latest_corroborated_tick,
            holds.clone(),
            Vec::new(),
            1,
            0,
            None,
            expected_root,
        )
        .expect("stage missing hold");
        env.runtime
            .block_on(env.db.write(&ctx.commit(), missing_batch))
            .expect("write missing hold");

        let drift_missing = verify_sweep_index(&env.db, &env.book).expect("verify missing");
        assert!(!drift_missing.is_green(), "{drift_missing:?}");
        assert!(
            drift_missing.drift.iter().any(|d| {
                d.contains(&format!("{:032x}", h2.vid.0))
                    && d.contains("omits unresolved timed hold")
            }),
            "expected missing-hold drift, got: {:?}",
            drift_missing.drift
        );

        // Drift 2: Coherently re-checksummed index with a corrupted/forged deadline on h1,
        // plus a corrupted page digest.
        let mut forged = decode_hold_page(&page0_bytes).expect("decode original");
        for item in &mut forged {
            if item.hold.vid == h1.vid {
                item.deadline_ns += 999_999;
            }
        }
        let root_row = env
            .db
            .vertex(sweep_index_vid())
            .expect("read")
            .expect("root");
        let expected_root = prop(&root_row, property::FA_PAYLOAD).cloned();
        let (_, forged_batch) = stage_sweep_index_write(
            env.book.book_id,
            clean_state.through,
            clean_state.latest_corroborated_tick,
            forged,
            Vec::new(),
            1,
            0,
            None,
            expected_root,
        )
        .expect("stage forged hold");
        env.runtime
            .block_on(env.db.write(&ctx.commit(), forged_batch))
            .expect("write forged hold");

        let drift_forged = verify_sweep_index(&env.db, &env.book).expect("verify forged");
        assert!(!drift_forged.is_green(), "{drift_forged:?}");
        assert!(
            drift_forged.drift.iter().any(|d| {
                d.contains(&format!("{:032x}", h1.vid.0))
                    && d.contains("disagrees with journal refold")
            }),
            "expected forged-entry drift, got: {:?}",
            drift_forged.drift
        );

        // Rebuild restores a clean index.
        env.runtime
            .block_on(rebuild_sweep_index(&mut env.db, &ctx, &env.book))
            .expect("rebuild_sweep_index");
        assert!(
            verify_sweep_index(&env.db, &env.book)
                .expect("verify rebuilt")
                .is_green()
        );
    }

    /// fa-0hs4.11: a page whose bytes no longer match its sealed digest is
    /// never trusted. The next advance (the daemon's per-cycle call) falls
    /// back to the exact rebuild instead of carrying the corrupt page
    /// forward, so the index refolds green and holds every live hold.
    #[test]
    fn a_corrupt_index_page_falls_back_to_the_exact_rebuild_on_advance() {
        let t0 = 1_773_532_800_000_000_000_u64;
        let mut env = SweepTestEnv::new();
        env.record_tick_at(t0, b"tick-0");
        env.post_timed_hold(60_000_000_000, b"hold-1");
        let ctx = env.ctx();
        env.runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .expect("advance_sweep_index");
        assert!(verify_sweep_index(&env.db, &env.book).unwrap().is_green());

        // Flip one payload bit of the hold page without resealing it.
        let page = sweep_index_page_vid(SWEEP_EXPIRY, 0);
        let row = env.db.vertex(page).expect("read").expect("page 0");
        let mut payload = bytes(&row, property::FA_PAYLOAD, "page0").expect("payload");
        let last = payload.len() - 1;
        payload[last] ^= 0x01;
        let mut tamper = WriteBatch::new(relation::IN_BOOK);
        tamper.set_vertex_property(
            page,
            property::FA_PAYLOAD,
            Some(scalar_bytes("tampered page", payload).expect("scalar")),
        );
        env.runtime
            .block_on(env.db.write(&ctx.commit(), tamper))
            .expect("write tampered page");
        let corrupt = verify_sweep_index(&env.db, &env.book).expect("verify corrupt");
        assert!(
            corrupt
                .drift
                .iter()
                .any(|d| d.contains("hold page 0 is missing, corrupted")),
            "{corrupt:?}"
        );

        env.post_timed_hold(90_000_000_000, b"hold-2");
        env.runtime
            .block_on(advance_sweep_index(&mut env.db, &ctx, &env.book))
            .expect("a corrupt page is rebuilt, never an advance failure");
        let verified = verify_sweep_index(&env.db, &env.book).expect("verify rebuilt");
        assert!(verified.is_green(), "{verified:?}");
        assert_eq!(verified.holds_checked, 2);
    }
}
