//! Registers as projections (plan §5.3, FA-INV-04).
//!
//! There are no balance rows in the journal. A register cell
//! `(account, unit, period)` is a deterministic fold over the committed
//! entry payloads of that period — the payloads, not the leg mirrors, because
//! the payload is what the digest covers. Every fold carries the watermark
//! (the highest commit sequence it saw) and a fold digest, so a materialized
//! register can be verified by refolding and comparing, and recovery can
//! discard and rebuild it. A register is never more authoritative than the
//! journal: `verify_period` is the proof, and drift is a finding, never a
//! correction applied to the journal.

#![forbid(unsafe_code)]
// 128-bit (amount) arithmetic only: clippy.toml exempts the narrower integers.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::disallowed_methods
)]

pub mod assertion;
pub mod availability;
pub mod checkpoint;
pub mod entity;
pub mod explain;
pub mod fx;
pub mod lots;
pub mod maintainer;
pub mod open_items;
pub mod reconciliation;
pub mod replay;
mod report;
mod report_history;
pub mod scoped;
pub mod zset_projection;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, btree_map};
use std::sync::atomic::{AtomicUsize, Ordering};

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_journal::rows::{
    AccountRow, PeriodRow, bytes, int, prop, resolutions, scalar_bytes, scalar_text, text,
};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    AccountType, ControlPayload, Entry, EntryClass, EntryOrigin, Id128, Writer, period_vid,
};
use fa_money::Side;
use fa_time::{DateDay, PeriodKind};
use fgdb::{Database, VertexRow, WriteBatch};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

pub use availability::{
    AccountAvailability, AvailabilityDrift, AvailabilityVerification, verify_availability,
};
pub use entity::{
    EntityActivity, EntityBalance, EntityCell, EntityCellKey, EntityFold, EntityStock,
    EntityVerification, RegisterEquals, check_register_equals, closing_balance,
    fold_period_by_entity, period_activity_by_entity, period_last_day, register_equals,
    stock_by_entity, verify_entities, verify_entities_each,
};
pub use explain::{BalanceExplanation, explain_balance, explain_balance_with_context};
pub use fx::functional_maintainer;
pub use fx::{
    CtaRollForwardSchedule, FUNCTIONAL_ACTIVITY_DIGEST_DOMAIN, FUNCTIONAL_FOLD_DIGEST_DOMAIN,
    FUNCTIONAL_STOCK_DIGEST_DOMAIN, FunctionalCell, FunctionalCellKey, FunctionalFold,
    FunctionalFoldWork, FunctionalStockCell, FunctionalStockCellKey, FunctionalStockFold,
    REMEASUREMENT_CERTIFICATE_DOMAIN, RemeasurementBasis, RemeasurementInputLine,
    RemeasurementLineResult, RemeasurementRunResult, TRANSACTION_AMOUNT_DOMAIN,
    TRANSLATION_CERTIFICATE_DOMAIN, TransactionAmount, TranslatedStatement, TranslationInputLine,
    TranslationItemKind, TranslationLineResult, UnvaluedForeignEntries, fold_functional_stock,
    fold_functional_stock_tagged, fold_period_functional, fold_period_functional_excluding_classes,
    fold_period_functional_tagged, fold_periods_functional_excluding_classes,
    fold_periods_functional_excluding_classes_counted, fold_periods_functional_tagged,
    plan_cta_deconsolidation_recycling, plan_remeasurement_entry, remeasure_temporal,
    translate_current_rate, unvalued_foreign_entries, verify_functional_fold,
    verify_functional_fold_excluding_classes, verify_functional_stock,
    verify_remeasurement_certificate, verify_translation_certificate,
};
pub use lots::{
    LotDisposalPlan, LotDisposalRequest, LotDisposalSlice, LotItem, LotReliefEdge, LotsReport,
    fold_lots_from_open_items, lots,
};
pub use maintainer::{
    Advance, HeadFold, PreparedAdvance, advance, fold_at, fold_at_with_context, head_fold,
    prepare_advance, publish_advance, rebuild, rebuild_periods, rebuild_reads_are_shared,
};
pub use open_items::{
    Application, AppliedDrift, OpenItem, OpenItemVerification, open_items, verify_open_items,
};
pub use reconciliation::{
    BANK_LINE_DOC_DOMAIN, BankStatementLine, BookCandidateEntry, MatcherConfig, PurchaseOrderLine,
    RECON_FOLD_DOMAIN, RECON_MATCH_DOMAIN, ReceivingReportLine, ReconciliationError,
    ReconciliationMatch, ReconciliationRegister, ResidualExplanation, ThreeWayMatchResult,
    ThreeWayMatchVerdict, UnpostedResidualFinding, VendorInvoiceLine,
    check_reconciled_through_lock, fold_reconciliation_register, match_bank_lines, match_three_way,
    normalize_counterparty, normalize_reference, verify_match_preserves_committed_amounts,
    verify_reconciliation_register,
};
pub use report_history::{ReportHistoryMemo, ReportHistoryWork};
pub use scoped::{
    ResolvedAccountSubtree, SUBTREE_COMMITMENT_DOMAIN, ScopedEntryObservation,
    ScopedPeriodActivity, ScopedReadWork, ScopedVisibleLeg, resolve_account_subtree_at,
    scoped_period_activity,
};
pub use zset_projection::{
    BitemporalProjectionIndex, FENWICK_CHUNK_SIZE, IndexedRelationship, ProjectionKey,
    ProjectionKind, ProjectionSlice, ProjectionWork, REL_KIND_CONTROLS, REL_KIND_OWNS,
    REL_KIND_RELATED_TO, ZSET_PROJECTION_DIGEST_DOMAIN, ZSet, accumulate_pure_entry_delta,
    key_matches_effective, zset_digest,
};

pub const FOLD_DIGEST_DOMAIN: &[u8] = b"fa:register-fold:v2";

/// Shared posting/report law for an unrepresentable registered cell.
pub const REGISTER_CAPACITY: &str = "FA-REF-198";

/// A retained registered cell cannot be represented. This is a diagnosis of
/// immutable source, never an instruction to rebalance or edit its history.
/// `by_entity` distinguishes a partition (`None` is the book's default entity)
/// from an aggregate across all entities. Cross-account totals are not cells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterCapacity {
    pub account: VId,
    pub unit_id: u32,
    pub functional: bool,
    pub pending: bool,
    pub side: Side,
    pub periods: Vec<String>,
    pub effective_through: Option<DateDay>,
    pub by_entity: bool,
    pub entity: Option<String>,
    pub source: fa_model::EntryRef,
    pub recorded_at: CommitSeq,
    pub known_at: CommitSeq,
    pub accumulated: i128,
    pub incoming: i128,
}

impl fmt::Display for RegisterCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "retained {} {} {:?} cell capacity: account {:032x}, unit {}, periods {:?}, effective through {:?}, entity {}; {} + {} exceeds i128::MAX at known-at {}; source entry {:032x} recorded at {}",
            if self.functional {
                "functional"
            } else {
                "native"
            },
            if self.pending { "pending" } else { "posted" },
            self.side,
            self.account.0,
            self.unit_id,
            self.periods,
            self.effective_through,
            if self.by_entity {
                self.entity.as_deref().unwrap_or("<default>")
            } else {
                "<all>"
            },
            self.accumulated,
            self.incoming,
            self.known_at.0,
            self.source.vid.0,
            self.recorded_at.0,
        )
    }
}

impl RegisterCapacity {
    /// Surface the existing catalog law without partial financial success.
    #[must_use]
    pub fn refusal(&self) -> fa_journal::Refusal {
        fa_journal::Refusal::new(
            REGISTER_CAPACITY,
            fa_journal::exit::REFUSAL,
            self.to_string(),
            "plan §4.4 / §5.2; limits.toml register_capacity (retained-history diagnosis)",
            format!(
                "preserve the immutable book and its source; inspect fa entry show {entry:032x} --json; an authorized owner can create a covering checkpoint with fa checkpoint create --grant witness --json, then export the source with fa proof inclusion --entry {entry:032x} --with-record --state <covering-state-oid> --out <new-file> --json, or the complete payload prefix with fa proof prefix --with-record --state <covering-state-oid> --out <new-file> --json; the checkpoint must cover known-at {known_at}; these bounded proofs preserve payloads, not accounting validity or document bytes; a reversal adds gross activity and cannot repair this historical capacity violation",
                entry = self.source.vid.0,
                known_at = self.known_at.0,
            ),
        )
        .at("account", format!("{:032x}", self.account.0))
        .at("unit", self.unit_id.to_string())
        .at("entry", format!("{:032x}", self.source.vid.0))
        .at("known_at", self.known_at.0)
        .at("recorded_at", self.recorded_at.0)
    }
}

pub(crate) fn capacity_add(
    slot: &mut i128,
    incoming: i128,
    diagnosis: impl FnOnce(i128) -> RegisterCapacity,
) -> Result<(), RegisterError> {
    *slot = slot
        .checked_add(incoming)
        .ok_or_else(|| RegisterError::Capacity(Box::new(diagnosis(*slot))))?;
    Ok(())
}

#[derive(Debug)]
pub enum RegisterError {
    Kernel(KernelError),
    Read(fgdb::ReadError),
    Write(fgdb::WriteError),
    /// A leg sum overflowed `i128` (the register ceiling).
    Overflow,
    /// A registered cell overflowed; retain its exact source and scope.
    Capacity(Box<RegisterCapacity>),
    /// Retained holds exceed the registered count a period snapshot can carry.
    PendingHoldLimit {
        period: String,
        count: usize,
    },
    InvalidSelection(String),
    /// The read names an account, period or entity this book does not have at
    /// the read's sequence; the refusal says which.
    Missing(Box<fa_journal::Refusal>),
    /// A report in the book's own currency covers foreign money without its
    /// value; the refusal names the entry and the way out.
    Unvalued(Box<fa_journal::Refusal>),
    Encoding(fa_model::EncodeError),
    /// A caller supplied an old or modified projection instead of the current fold.
    StaleFold,
    /// Derived cells or their maintenance metadata disagree. Rebuild from the journal.
    ProjectionDrift(String),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(e) => write!(f, "{e}"),
            Self::Read(e) => write!(f, "substrate read: {e:?}"),
            Self::Write(e) => write!(f, "substrate write: {e:?}"),
            Self::Overflow => write!(f, "a register sum overflowed"),
            Self::Capacity(diagnosis) => write!(f, "{diagnosis}"),
            Self::PendingHoldLimit { period, count } => write!(
                f,
                "period `{period}` has {count} unresolved holds and its register snapshot can carry at most {}. Resolve holds in that period down to the limit, then retry register maintenance",
                fa_model::limits::MAX_BATCH_ENTRIES
            ),
            Self::InvalidSelection(e) => write!(f, "invalid report selection: {e}"),
            Self::Missing(refusal) | Self::Unvalued(refusal) => {
                write!(f, "{}", refusal.message)
            }
            Self::Encoding(e) => write!(f, "register encoding: {e}"),
            Self::StaleFold => write!(
                f,
                "register fold changed; refold the journal before materializing"
            ),
            Self::ProjectionDrift(what) => write!(
                f,
                "register projection drift: {what}; rebuild from the journal"
            ),
        }
    }
}

impl core::error::Error for RegisterError {}

impl From<KernelError> for RegisterError {
    fn from(e: KernelError) -> Self {
        Self::Kernel(e)
    }
}
impl From<fgdb::ReadError> for RegisterError {
    fn from(e: fgdb::ReadError) -> Self {
        Self::Read(e)
    }
}
impl From<fgdb::WriteError> for RegisterError {
    fn from(e: fgdb::WriteError) -> Self {
        Self::Write(e)
    }
}

/// `(account, unit, period)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellKey {
    pub account: VId,
    pub unit_id: u32,
    pub period: String,
}

/// One register cell: non-negative monotone sums (plan §4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub key: CellKey,
    pub debits: i128,
    pub credits: i128,
    pub entry_count: u64,
}

impl Cell {
    /// Checked debits minus credits (positive = debit balance).
    /// Returns `None` if the subtraction overflows `i128`.
    #[must_use]
    pub fn net(&self) -> Option<i128> {
        self.debits.checked_sub(self.credits)
    }
}

/// The fold of one period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fold {
    pub period: String,
    /// Sorted by key.
    pub cells: Vec<Cell>,
    /// Outstanding reservations, keyed on the original Pending's period.
    pub pending: Vec<Cell>,
    /// The highest contributing commit, including cross-period releases
    /// and the finalization that activates staged migration chunks.
    pub watermark: Option<CommitSeq>,
    /// Posting entries contributing to `cells` (excludes reservations/releases).
    pub entries: u64,
    pub fold_digest: [u8; 32],
    /// Rolling BLAKE3 over posted leg contributions in `(commit_seq, entry_vid, ordinal)` order.
    pub(crate) posted_legs_digest: [u8; 32],
    /// Per-entry leg contribution digests of unresolved `Pending` holds, ordered by `(commit_seq, entry_vid)`.
    pub(crate) pending_holds: BTreeMap<(CommitSeq, VId), [u8; 32]>,
}

impl Fold {
    /// The unresolved `Pending` holds the fold digest commits to: each hold's
    /// leg contribution digest, keyed by `(commit_seq, entry_vid)`. Read-only;
    /// the fold alone maintains them.
    #[must_use]
    pub fn pending_holds(&self) -> &BTreeMap<(CommitSeq, VId), [u8; 32]> {
        &self.pending_holds
    }

    fn check_pending_hold_limit(&self) -> Result<(), RegisterError> {
        let count = self.pending_holds.len();
        if count > fa_model::limits::MAX_BATCH_ENTRIES {
            return Err(RegisterError::PendingHoldLimit {
                period: self.period.clone(),
                count,
            });
        }
        Ok(())
    }
}

/// `vid(Register) = H("fa:vid:register:v1" ‖ book ‖ account ‖ unit ‖ period)`.
#[must_use]
// The period code's length prefix: a period ref is at most
// MAX_PERIOD_REF_BYTES (32) bytes, far inside u32.
#[allow(clippy::cast_possible_truncation)]
pub fn register_vid(book: Id128, key: &CellKey) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:register:v1");
    h.update(&book.0);
    h.update(&key.account.0.to_le_bytes());
    h.update(&key.unit_id.to_le_bytes());
    h.update(&(key.period.len() as u32).to_le_bytes());
    h.update(key.period.as_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

pub(crate) fn fold_leg_contribution(
    prev: [u8; 32],
    (commit_seq, entry, ordinal): (CommitSeq, VId, u16),
    account: VId,
    unit_id: u32,
    side: Side,
    mantissa: i128,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:register-leg-contribution:v1");
    h.update(&prev);
    h.update(&commit_seq.0.to_le_bytes());
    h.update(&entry.0.to_le_bytes());
    h.update(&ordinal.to_le_bytes());
    h.update(&account.0.to_le_bytes());
    h.update(&unit_id.to_le_bytes());
    h.update(&[match side {
        Side::Debit => 0,
        Side::Credit => 1,
    }]);
    h.update(&mantissa.to_le_bytes());
    h.finalize().0
}

pub(crate) fn fold_entry_contributions(
    mut acc: [u8; 32],
    commit_seq: CommitSeq,
    entry_vid: VId,
    entry: &Entry,
) -> Result<[u8; 32], RegisterError> {
    for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
        let ordinal = u16::try_from(ordinal)
            .map_err(|_| KernelError::Corrupt("leg ordinal exceeds u16".into()))?;
        acc = fold_leg_contribution(
            acc,
            (commit_seq, entry_vid, ordinal),
            leg.account_ref,
            leg.amount.unit.0,
            leg.side,
            leg.amount.mantissa,
        );
    }
    Ok(acc)
}

pub(crate) fn digest_of(
    period: &str,
    cells: &[Cell],
    pending: &[Cell],
    watermark: Option<CommitSeq>,
    posted_legs_digest: [u8; 32],
    pending_holds: &BTreeMap<(CommitSeq, VId), [u8; 32]>,
) -> Result<[u8; 32], RegisterError> {
    let mut w = Writer::new();
    w.str(period);
    w.opt(watermark.as_ref(), |w, s| {
        w.u64(s.0);
    });
    w.fixed(&posted_legs_digest);
    let holds: Vec<_> = pending_holds.iter().collect();
    w.list(&holds, |w, ((seq, vid), digest)| {
        w.u64(seq.0).u128(vid.0).fixed(*digest);
    });
    for column in [cells, pending] {
        w.list(column, |w, c| {
            w.u128(c.key.account.0)
                .u32(c.key.unit_id)
                .str(&c.key.period)
                .i128(c.debits)
                .i128(c.credits)
                .u64(c.entry_count);
        });
    }
    let mut h = Hasher::new();
    h.update(FOLD_DIGEST_DOMAIN);
    h.update(&w.finish().map_err(RegisterError::Encoding)?);
    Ok(h.finalize().0)
}

/// The commit sequence a known-at selection pins: the head when `None`.
/// Public for the analytics layer (fa-lantern), which reads the snapshot
/// the folds read.
pub fn resolve_known_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    known_at: Option<CommitSeq>,
) -> Result<CommitSeq, RegisterError> {
    let head = db.frontier()?;
    let seq = known_at.unwrap_or(head);
    if seq > head {
        return Err(RegisterError::InvalidSelection(format!(
            "known-at sequence {} is beyond book head {}",
            seq.0, head.0
        )));
    }
    Ok(seq)
}

pub(crate) fn period_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    code: &str,
    seq: CommitSeq,
) -> Result<PeriodRow, RegisterError> {
    let row = db
        .vertex_at(period_vid(&book.calendar.id, code), seq)?
        .filter(|r| r.labels.contains(&label::PERIOD))
        .ok_or_else(|| {
            RegisterError::Missing(Box::new(fa_journal::Refusal::unknown_period(code, seq)))
        })?;
    Ok(PeriodRow::decode(&row)?)
}

/// Read the authoritative payloads in a fixed historical snapshot. Derived
/// IN_PERIOD edges are not an input: a damaged projection cannot hide a posting.
/// The FA-INV-07 migration predicate applies here, once, for every fold:
/// a chunk of a migration run is selected only where its run is Finalized
/// at `seq` (`fa_journal::migration::visible_at`, plan §8.6).
/// Public for the analytics layer (fa-lantern): one entry-stream reader for
/// every fold and procedure, so the migration predicate is applied in one
/// place.
pub fn entries_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    entries_at_counted(db, book, seq, &mut EntryReadCount::default())
}

/// [`entries_at`] over an already read `Database::vertices_at(seq)` snapshot
/// so callers such as Lantern's [`Snapshot::read`] do not re-scan the entire
/// vertex population.
pub fn entries_from_rows_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
    rows: &[VertexRow],
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    entries_from_rows_at_counted(db, book, seq, rows, &mut EntryReadCount::default())
}

/// Work performed by the entry selector itself. Migration run lookups,
/// storage-fragment authentication reads and subsequent folding are separate
/// work, not hidden in these counts.
#[derive(Default)]
pub(crate) struct EntryReadCount {
    pub vertices_read: usize,
    pub entries_decoded: usize,
}

/// The label, payload and coordinate checks shared by a literal selection
/// and the replay verifier's changed-vertex selection (fa-vr7q).
pub(crate) fn entry_from_row<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    book: &BookContext,
    seq: CommitSeq,
) -> Result<Option<Entry>, RegisterError> {
    if !row.labels.contains(&label::ENTRY) {
        return Ok(None);
    }
    let entry = fa_journal::entry_storage::decode_at(db, row, seq)?;
    if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
        return Err(KernelError::Corrupt(
            "entry coordinate does not belong to this trunk book".into(),
        )
        .into());
    }
    Ok(Some(entry))
}

pub(crate) fn entries_at_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
    work: &mut EntryReadCount,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    entries_at_counted_with_context(db, None, book, seq, work)
}

pub(crate) fn entries_at_counted_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    seq: CommitSeq,
    work: &mut EntryReadCount,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    report_checkpoint(cx)?;
    let rows = fa_journal::op_witness::vertices_at(db, seq)?;
    entries_from_rows_at_counted_with_context(db, cx, book, seq, &rows, work)
}

fn entries_from_rows_at_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
    rows: &[VertexRow],
    work: &mut EntryReadCount,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    entries_from_rows_at_counted_with_context(db, None, book, seq, rows, work)
}

fn entries_from_rows_at_counted_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    seq: CommitSeq,
    rows: &[VertexRow],
    work: &mut EntryReadCount,
) -> Result<Vec<(VId, Entry, CommitSeq)>, RegisterError> {
    report_checkpoint(cx)?;
    let mut entries = Vec::new();
    let mut runs = BTreeMap::new();
    for row in rows {
        report_checkpoint(cx)?;
        work.vertices_read = work.vertices_read.saturating_add(1);
        if row.labels.contains(&label::ENTRY) {
            work.entries_decoded = work.entries_decoded.saturating_add(1);
        }
        let Some(entry) = entry_from_row(db, row, book, seq)? else {
            continue;
        };
        if !fa_journal::migration::visible_at(db, &entry, seq, &mut runs)? {
            continue;
        }
        entries.push((row.vid, entry, row.created_at));
    }
    entries.sort_by_key(|(vid, _, created_at)| (*created_at, vid.0));
    Ok(entries)
}

pub(crate) fn migration_activations(
    entries: &[(VId, Entry, CommitSeq)],
) -> Result<BTreeMap<VId, CommitSeq>, RegisterError> {
    migration_finalizations(entries.iter().map(|(_, entry, seq)| (entry, *seq)))
}

/// Visibility changes are contributions too. Resolve them from immutable
/// control payloads without changing any entry's real creation sequence.
pub fn migration_finalizations<'e>(
    entries: impl IntoIterator<Item = (&'e Entry, CommitSeq)>,
) -> Result<BTreeMap<VId, CommitSeq>, RegisterError> {
    let mut activated = BTreeMap::new();
    for (entry, seq) in entries {
        if let Some(ControlPayload::MigrationControl {
            run_ref,
            kind: fa_journal::migration::kind::FINALIZE,
            ..
        }) = &entry.proposal.control
            && activated.insert(*run_ref, seq).is_some()
        {
            return Err(KernelError::Corrupt("duplicate migration finalization".into()).into());
        }
    }
    Ok(activated)
}

/// The sequence from which `entry` counts: a migrated one from its run's
/// finalization ([`migration_finalizations`]), any other from its creation.
pub fn contribution_seq(
    entry: &Entry,
    created_at: CommitSeq,
    activated: &BTreeMap<VId, CommitSeq>,
) -> Result<CommitSeq, RegisterError> {
    let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
        return Ok(created_at);
    };
    let finalized_at = activated
        .get(run_ref)
        .copied()
        .filter(|at| *at > created_at)
        .ok_or_else(|| {
            KernelError::Corrupt("visible migration chunk lacks a later finalization".into())
        })?;
    Ok(finalized_at)
}

/// The period an entry's effective date (and declared period, if any)
/// resolves to. Public for the analytics layer (fa-lantern).
pub fn entry_period(book: &BookContext, entry: &Entry) -> Result<String, RegisterError> {
    let date = entry.proposal.effective_date;
    let fy = book
        .calendar
        .fiscal_year_of(date)
        .map_err(KernelError::from)?;
    let periods = book
        .calendar
        .periods_for_year(fy)
        .map_err(KernelError::from)?;
    fa_time::resolve_period(
        &periods,
        date,
        entry
            .proposal
            .effective_period
            .as_ref()
            .map(|p| p.code.as_str()),
    )
    .map(|p| p.code.clone())
    .map_err(|e| KernelError::Corrupt(format!("entry period: {e:?}")).into())
}

/// [`entry_period`] over a stream of entries. An entry's period depends
/// only on its effective date, its declared period and the book's calendar,
/// so each distinct pair is resolved once instead of rebuilding the fiscal
/// year's periods for every entry (fa-rbs3). Errors are not kept: asking
/// again gives [`entry_period`]'s error again.
pub(crate) struct PeriodOf<'a> {
    book: &'a BookContext,
    resolved: BTreeMap<(DateDay, Option<String>), String>,
}

impl<'a> PeriodOf<'a> {
    pub(crate) fn new(book: &'a BookContext) -> Self {
        Self {
            book,
            resolved: BTreeMap::new(),
        }
    }

    pub(crate) fn period(&mut self, entry: &Entry) -> Result<&str, RegisterError> {
        let key = (
            entry.proposal.effective_date,
            entry
                .proposal
                .effective_period
                .as_ref()
                .map(|p| p.code.clone()),
        );
        Ok(match self.resolved.entry(key) {
            btree_map::Entry::Occupied(known) => known.into_mut().as_str(),
            btree_map::Entry::Vacant(new) => new.insert(entry_period(self.book, entry)?).as_str(),
        })
    }
}

fn add_entry(
    cells: &mut BTreeMap<CellKey, Cell>,
    entry: &Entry,
    period: &str,
    (vid, recorded_at): (VId, CommitSeq),
    known_at: CommitSeq,
) -> Result<(), RegisterError> {
    let mut touched = BTreeSet::new();
    for leg in &entry.proposal.legs {
        let key = CellKey {
            account: leg.account_ref,
            unit_id: leg.amount.unit.0,
            period: period.into(),
        };
        let cell = cells.entry(key.clone()).or_insert_with(|| Cell {
            key: key.clone(),
            debits: 0,
            credits: 0,
            entry_count: 0,
        });
        let slot = match leg.side {
            Side::Debit => &mut cell.debits,
            Side::Credit => &mut cell.credits,
        };
        capacity_add(slot, leg.amount.mantissa, |accumulated| RegisterCapacity {
            account: key.account,
            unit_id: key.unit_id,
            functional: false,
            pending: entry.proposal.class == EntryClass::PENDING,
            side: leg.side,
            periods: vec![period.into()],
            effective_through: None,
            by_entity: false,
            entity: None,
            source: entry.entry_ref(vid),
            recorded_at,
            known_at,
            accumulated,
            incoming: leg.amount.mantissa,
        })?;
        touched.insert(key);
    }
    for key in touched {
        let cell = cells
            .get_mut(&key)
            .ok_or_else(|| KernelError::Corrupt("missing fold cell".into()))?;
        cell.entry_count = cell
            .entry_count
            .checked_add(1)
            .ok_or(RegisterError::Overflow)?;
    }
    Ok(())
}

/// Fold posted amounts and outstanding reservations from immutable payloads.
/// A resolution releases the original period's entire hold, even when its
/// posted sub-vector belongs to a later period (plan §5.4).
pub fn fold_period<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
) -> Result<Fold, RegisterError> {
    fold_period_at(db, book, period_code, None)
}

pub fn fold_period_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
) -> Result<Fold, RegisterError> {
    fold_period_counted(db, book, period_code, known_at).map(|(fold, _)| fold)
}

/// [`fold_period_at`] for each of `periods`, in their order, reading and
/// decoding the journal once for all of them rather than once per period
/// (fa-rbs3). The result, an error included, is the one folding each period
/// alone in order returns.
pub fn fold_periods_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
    known_at: Option<CommitSeq>,
) -> Result<Vec<Fold>, RegisterError> {
    // An empty request reads nothing, as no single-period fold would.
    if periods.is_empty() {
        return Ok(Vec::new());
    }
    let seq = resolve_known_at(db, known_at)?;
    let mut folds = folds_at(db, book, &periods.iter().copied().collect(), seq, None);
    let mut ordered = Vec::with_capacity(periods.len());
    for period in periods {
        if let Some(Ok((fold, _))) = folds.get(*period) {
            ordered.push(fold.clone());
            continue;
        }
        return Err(match folds.remove(*period) {
            Some(Err(error)) => error,
            _ => KernelError::Corrupt("a requested period has no fold".into()).into(),
        });
    }
    Ok(ordered)
}

/// Each of `periods` folded at `seq` exactly as [`fold_period_counted`] folds
/// it alone: from one read and decode of the prefix when every fold
/// succeeds; when any fails, every period is folded alone again, so each
/// result, an error included, is the single fold's (fa-rbs3). Errors come
/// only from damaged books, where the cost of exactness does not matter.
/// `read` is [`entries_at`] of `db` at `seq` when the caller already holds it.
pub(crate) fn folds_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &BTreeSet<&str>,
    seq: CommitSeq,
    read: Option<&[(VId, Entry, CommitSeq)]>,
) -> PeriodFolds {
    let together = || -> Result<_, RegisterError> {
        resolve_known_at(db, Some(seq))?;
        for period in periods {
            period_at(db, book, period, seq)?;
        }
        match read {
            Some(entries) => fold_entries(book, entries, periods, seq),
            None => fold_entries(book, &entries_at(db, book, seq)?, periods, seq),
        }
    };
    match together() {
        Ok(folds) => folds
            .into_iter()
            .map(|(period, fold)| (period, Ok(fold)))
            .collect(),
        Err(_) => periods
            .iter()
            .map(|period| {
                (
                    (*period).to_string(),
                    fold_period_counted(db, book, period, Some(seq)),
                )
            })
            .collect(),
    }
}

/// Each requested period's fold and leg count, or the error folding that
/// period alone gives ([`folds_at`]).
pub(crate) type PeriodFolds = BTreeMap<String, Result<(Fold, u64), RegisterError>>;

/// Take one period's fold out of [`folds_at`]'s answer.
pub(crate) fn take_fold(
    folds: &mut PeriodFolds,
    period: &str,
) -> Result<(Fold, u64), RegisterError> {
    folds.remove(period).unwrap_or_else(|| {
        Err(KernelError::Corrupt("a requested period has no fold".into()).into())
    })
}

/// [`fold_period_at`], with the number of legs it added to cells, posted
/// and held: the fold's own count of the work it did, which a rebuild
/// reports as its work witness (plan §17, fa-ykbp).
pub(crate) fn fold_period_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    known_at: Option<CommitSeq>,
) -> Result<(Fold, u64), RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    period_at(db, book, period_code, seq)?;
    fold_period_from(None, book, &entries_at(db, book, seq)?, period_code, seq)
}

/// [`fold_period_counted`] over the entries already read at `seq`.
pub(crate) fn fold_period_from(
    cx: Option<&QueryCx>,
    book: &BookContext,
    entries: &[(VId, Entry, CommitSeq)],
    period_code: &str,
    seq: CommitSeq,
) -> Result<(Fold, u64), RegisterError> {
    fold_entries_with_context(cx, book, entries, &BTreeSet::from([period_code]), seq)?
        .into_values()
        .next()
        .ok_or_else(|| KernelError::Corrupt("a requested period has no fold".into()).into())
}

/// One period's fold while the entry stream passes ([`fold_entries`]).
#[derive(Default)]
struct PeriodFold {
    cells: BTreeMap<CellKey, Cell>,
    pending: BTreeMap<CellKey, Cell>,
    watermark: Option<CommitSeq>,
    count: u64,
    legs: u64,
    posted_legs_digest: [u8; 32],
    pending_holds: BTreeMap<(CommitSeq, VId), [u8; 32]>,
}

/// Fold each of `periods` from one entry stream, as [`entries_at`] returns
/// it for the fold's prefix, with each fold's leg count. The journal is read
/// and decoded once for every period rather than once per period (fa-rbs3);
/// a single period's fold is this with one code, so a period folds the same
/// whether alone or beside others. An error is the first one the stream meets.
/// `seq` is the prefix the entries were read at, the known-at a capacity
/// witness names.
pub(crate) fn fold_entries(
    book: &BookContext,
    entries: &[(VId, Entry, CommitSeq)],
    periods: &BTreeSet<&str>,
    seq: CommitSeq,
) -> Result<BTreeMap<String, (Fold, u64)>, RegisterError> {
    fold_entries_with_context(None, book, entries, periods, seq)
}

fn fold_entries_with_context(
    cx: Option<&QueryCx>,
    book: &BookContext,
    entries: &[(VId, Entry, CommitSeq)],
    periods: &BTreeSet<&str>,
    seq: CommitSeq,
) -> Result<BTreeMap<String, (Fold, u64)>, RegisterError> {
    report_checkpoint(cx)?;
    let resolved = resolutions(entries)?;
    let activated = migration_activations(entries)?;
    let mut folds: BTreeMap<&str, PeriodFold> = periods
        .iter()
        .map(|period| (*period, PeriodFold::default()))
        .collect();
    let mut period_of = PeriodOf::new(book);
    for (vid, entry, created_at) in entries {
        report_checkpoint(cx)?;
        if entry.proposal.legs.is_empty() {
            continue;
        }
        let Some(period_code) = periods.get(period_of.period(entry)?).copied() else {
            continue;
        };
        let Some(fold) = folds.get_mut(period_code) else {
            continue;
        };
        let (vid, created_at) = (*vid, *created_at);
        let contribution = contribution_seq(entry, created_at, &activated)?;
        fold.watermark = Some(
            fold.watermark
                .map_or(contribution, |w: CommitSeq| w.max(contribution)),
        );
        if entry.proposal.class == EntryClass::PENDING {
            if let Some(release) = resolved.get(&vid) {
                fold.watermark = Some(fold.watermark.map_or(*release, |w| w.max(*release)));
            } else {
                add_entry(
                    &mut fold.pending,
                    entry,
                    period_code,
                    (vid, created_at),
                    seq,
                )?;
                fold.legs = fold
                    .legs
                    .checked_add(entry.proposal.legs.len() as u64)
                    .ok_or(RegisterError::Overflow)?;
                let hold_digest = fold_entry_contributions([0u8; 32], created_at, vid, entry)?;
                fold.pending_holds.insert((created_at, vid), hold_digest);
            }
        } else {
            fold.count = fold.count.checked_add(1).ok_or(RegisterError::Overflow)?;
            add_entry(&mut fold.cells, entry, period_code, (vid, created_at), seq)?;
            fold.legs = fold
                .legs
                .checked_add(entry.proposal.legs.len() as u64)
                .ok_or(RegisterError::Overflow)?;
            fold.posted_legs_digest =
                fold_entry_contributions(fold.posted_legs_digest, created_at, vid, entry)?;
        }
    }
    folds
        .into_iter()
        .map(|(period_code, fold)| {
            let cells: Vec<Cell> = fold.cells.into_values().collect();
            let pending: Vec<Cell> = fold.pending.into_values().collect();
            let fold_digest = digest_of(
                period_code,
                &cells,
                &pending,
                fold.watermark,
                fold.posted_legs_digest,
                &fold.pending_holds,
            )?;
            Ok((
                period_code.to_string(),
                (
                    Fold {
                        period: period_code.to_string(),
                        cells,
                        pending,
                        watermark: fold.watermark,
                        entries: fold.count,
                        fold_digest,
                        posted_legs_digest: fold.posted_legs_digest,
                        pending_holds: fold.pending_holds,
                    },
                    fold.legs,
                ),
            ))
        })
        .collect()
}

type CellValues = (i128, i128, u64);

/// A materialized row contains both columns, including a zero posted column
/// for an account which only has an outstanding reservation.
pub(crate) fn fold_columns(fold: &Fold) -> BTreeMap<&CellKey, (CellValues, CellValues)> {
    let mut columns = BTreeMap::new();
    for c in &fold.cells {
        columns.entry(&c.key).or_insert(((0, 0, 0), (0, 0, 0))).0 =
            (c.debits, c.credits, c.entry_count);
    }
    for c in &fold.pending {
        columns.entry(&c.key).or_insert(((0, 0, 0), (0, 0, 0))).1 =
            (c.debits, c.credits, c.entry_count);
    }
    columns
}

/// Write the fold as `Register` vertices (derived state; rebuilt on demand).
pub async fn materialize<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    fold: &Fold,
) -> Result<CommitSeq, RegisterError> {
    // The API accepts a Fold for inspection, not as a new source of truth.
    // Exclusive access to Database keeps this check and publication together.
    let (literal, legs) = fold_period_counted(db, book, &fold.period, None)?;
    if literal != *fold {
        return Err(RegisterError::StaleFold);
    }
    // Preserve the existing empty-materialization no-op. Explicit advance
    // initializes maintenance metadata even for an empty period; materialize
    // only needs that state when there are cells, repairs, or an existing cursor.
    if fold.cells.is_empty()
        && fold.pending.is_empty()
        && db
            .vertex(maintainer::state_vid(book.book_id, &fold.period))?
            .is_none()
        && db
            .vertex(checkpoint::head_vid(book.book_id, &fold.period))?
            .is_none()
        && materialize_batch(db, book, fold)?.is_empty()
    {
        return Ok(db.frontier()?);
    }
    let prepared = maintainer::prepare_fold(db, book, literal, legs)?;
    Ok(maintainer::publish_advance(db, ctx, book, prepared)
        .await?
        .published_at)
}

/// [`materialize`] of each of `periods`' literal folds, in order, from one
/// read of the book where that is exact (`maintainer::SharedRebuild`),
/// with each fold and the frontier it left. Each result, an error included,
/// is the one folding that period and materializing the fold gives at its
/// turn, and the results stop after the first error (fa-rbs3).
pub async fn materialize_periods<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    periods: &[&str],
) -> Vec<Result<(Fold, CommitSeq), RegisterError>> {
    let mut shared = maintainer::SharedRebuild::read(db, book, periods);
    let mut results = Vec::with_capacity(periods.len());
    for period in periods {
        let held = shared.as_mut().and_then(|reads| reads.fold(db, period));
        let result = match (shared.as_mut(), held) {
            (Some(reads), Some((fold, legs))) => reads.materialize(db, ctx, book, fold, legs).await,
            _ => match fold_period_at(db, book, period, None) {
                Ok(fold) => materialize(db, ctx, book, &fold)
                    .await
                    .map(|seq| (fold, seq)),
                Err(error) => Err(error),
            },
        };
        let stop = result.is_err();
        results.push(result);
        if stop {
            break;
        }
    }
    results
}

/// Every `IN_PERIOD` edge by its source, as `(eid, dst)` in scan order: one
/// pass over the book's edges instead of one per register cell (fa-rbs3).
fn period_memberships(edges: &[fgdb::EdgeRecord]) -> BTreeMap<VId, Vec<(fgdb_types::EId, VId)>> {
    let mut by_source: BTreeMap<VId, Vec<(fgdb_types::EId, VId)>> = BTreeMap::new();
    for edge in edges {
        if edge.entry.relation == relation::IN_PERIOD {
            by_source
                .entry(edge.entry.src)
                .or_default()
                .push((edge.entry.eid, edge.entry.dst));
        }
    }
    by_source
}

/// Build the projection write without publishing it, so maintenance can
/// publish its cursor in the same transaction. Callers validate the fold.
fn materialize_batch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: &Fold,
) -> Result<WriteBatch, RegisterError> {
    let rows = RegisterRows::from_vertices(fa_journal::op_witness::vertices(db)?);
    materialize_batch_in(
        db,
        book,
        fold,
        &rows,
        &period_memberships(&fa_journal::op_witness::edges(db)?),
    )
}

/// Write only `fold`'s active cells when an incremental advance has already
/// authenticated the period's previous cells and retired none of them. Each
/// target cell is point-read to guard against authoritative-label collision
/// without scanning the entire book's vertices or edges (`fa-0hs4.6`).
pub(crate) fn materialize_batch_incremental<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: &Fold,
) -> Result<WriteBatch, RegisterError> {
    let pvid = period_vid(&book.calendar.id, &fold.period);
    let frontier = db.frontier()?;
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    for (key, (posted, pending)) in fold_columns(fold) {
        let rvid = register_vid(book.book_id, key);
        if let Some(row) = db.vertex(rvid)?
            && row.labels.iter().any(|l| *l != label::REGISTER)
        {
            return Err(KernelError::Corrupt(
                "register identity also belongs to an authoritative object".into(),
            )
            .into());
        }
        stage_register_cell(&mut batch, book, fold, pvid, frontier, key, posted, pending)?;
    }
    Ok(batch)
}

#[allow(clippy::too_many_arguments)]
fn stage_register_cell(
    batch: &mut WriteBatch,
    book: &BookContext,
    fold: &Fold,
    pvid: VId,
    frontier: CommitSeq,
    key: &CellKey,
    posted: CellValues,
    pending: CellValues,
) -> Result<(), RegisterError> {
    let rvid = register_vid(book.book_id, key);
    batch.ensure_vertex(
        rvid,
        vec![label::REGISTER],
        vec![(
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        )],
    );
    batch.set_vertex_label(rvid, label::REGISTER, true);
    let props = [
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (
            property::ACCOUNT_REF,
            scalar_bytes("account_ref", key.account.0.to_le_bytes().to_vec())?,
        ),
        (
            property::UNIT_ID,
            CanonicalScalar::Int(i64::from(key.unit_id)),
        ),
        (
            property::EFFECTIVE_PERIOD,
            scalar_text("effective_period", &key.period)?,
        ),
        (
            property::DEBITS_POSTED,
            scalar_bytes("debits_posted", posted.0.to_le_bytes().to_vec())?,
        ),
        (
            property::CREDITS_POSTED,
            scalar_bytes("credits_posted", posted.1.to_le_bytes().to_vec())?,
        ),
        (
            property::ENTRY_COUNT,
            CanonicalScalar::Int(i64::try_from(posted.2).map_err(|_| RegisterError::Overflow)?),
        ),
        (
            property::DEBITS_PENDING,
            scalar_bytes("debits_pending", pending.0.to_le_bytes().to_vec())?,
        ),
        (
            property::CREDITS_PENDING,
            scalar_bytes("credits_pending", pending.1.to_le_bytes().to_vec())?,
        ),
        (
            property::PENDING_COUNT,
            CanonicalScalar::Int(i64::try_from(pending.2).map_err(|_| RegisterError::Overflow)?),
        ),
        (
            property::WATERMARK,
            CanonicalScalar::Int(
                i64::try_from(fold.watermark.map_or(0, |w| w.0))
                    .map_err(|_| RegisterError::Overflow)?,
            ),
        ),
        (
            property::FA_FOLD_DIGEST,
            scalar_bytes("_fa_fold_digest", fold.fold_digest.to_vec())?,
        ),
    ];
    for (k, v) in props {
        batch.set_vertex_property(rvid, k, Some(v));
    }
    // A removed edge ID is spent in the substrate. A repair therefore
    // uses a fresh deterministic projection identity at this frontier.
    let mut h = Hasher::new();
    h.update(b"fa:register-membership:v1");
    h.update(&rvid.0.to_le_bytes());
    h.update(&pvid.0.to_le_bytes());
    h.update(&frontier.0.to_le_bytes());
    let mut lo = [0; 16];
    lo.copy_from_slice(&h.finalize().0[..16]);
    batch.ensure_edge_by_triple(fgdb_types::EId(u128::from_le_bytes(lo)), rvid, pvid, vec![]);
    Ok(())
}

/// [`materialize_batch`] among `rows`, the book's indexed current vertices, and
/// `memberships`, its current period memberships by source.
fn materialize_batch_in<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: &Fold,
    rows: &RegisterRows,
    memberships: &Memberships,
) -> Result<WriteBatch, RegisterError> {
    let pvid = period_vid(&book.calendar.id, &fold.period);
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    let expected: BTreeSet<_> = fold
        .cells
        .iter()
        .chain(fold.pending.iter())
        .map(|c| register_vid(book.book_id, &c.key))
        .collect();
    let candidates = stored_registers_in(db, book, fold, rows)?;
    for row in candidates.values() {
        if row.labels.iter().any(|l| *l != label::REGISTER) {
            return Err(KernelError::Corrupt(
                "register identity also belongs to an authoritative object".into(),
            )
            .into());
        }
        if !expected.contains(&row.vid) {
            // Derived cells may be retired, but their identity must remain
            // reusable if a later legitimate posting creates this cell.
            batch.set_vertex_label(row.vid, label::REGISTER, false);
            batch.set_vertex_property(row.vid, property::EFFECTIVE_PERIOD, None);
        }
        for (eid, dst) in memberships.get(&row.vid).into_iter().flatten() {
            if !expected.contains(&row.vid) || *dst != pvid {
                batch.delete_edge(*eid);
            }
        }
    }
    let frontier = db.frontier()?;
    for (key, (posted, pending)) in fold_columns(fold) {
        stage_register_cell(&mut batch, book, fold, pvid, frontier, key, posted, pending)?;
    }
    Ok(batch)
}

/// One stored cell that disagrees with the refold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drift {
    pub key: CellKey,
    pub stored: Option<(i128, i128, u64)>,
    pub refolded: (i128, i128, u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheStatus {
    /// No maintenance header or stored cells exist. There is no cache to
    /// disagree with the journal, so the period is green and every entry is
    /// unread lag (`stale`), but no processed journal prefix is certified.
    Uninitialized,
    /// Stored cells and the maintenance header agree with their journal prefix.
    Verified,
    /// Stored cells, metadata, or the authoritative prefix disagree.
    Corrupt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification {
    pub period: String,
    pub cache_status: CacheStatus,
    /// The journal prefix independently verified against the current stored
    /// cells. None on a mismatch or an uninitialized cache. This is the
    /// processed basis, not the last monetary contribution.
    pub verified_through: Option<CommitSeq>,
    /// Whether journal entries remain after the checked basis. Meaningful
    /// only when is_green(); corruption never becomes ordinary lag.
    pub stale: bool,
    /// Book-wide unread Entry creations, including controls and staged
    /// migrations. Projection-only commits do not contribute to this count.
    /// Counted by the pinned substrate's `(vid, created_at)` identity; a
    /// replaced prefix identity is corruption, not a second legitimate entry.
    pub lag_entries: usize,
    pub cells_checked: usize,
    pub drift: Vec<Drift>,
    pub pending_drift: Vec<Drift>,
    /// Membership, identity, or metadata mismatches, even if amounts agree.
    pub projection_errors: Vec<String>,
    pub refold_digest: [u8; 32],
    /// The fold digest the stored registers claim, when they agree with each
    /// other; `None` when no register is stored or they disagree.
    pub stored_digest: Option<[u8; 32]>,
}

impl Verification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
            && self.pending_drift.is_empty()
            && self.projection_errors.is_empty()
            && (self.cells_checked == 0 || self.stored_digest == Some(self.refold_digest))
    }
}

/// The current vertex scan, indexed once for register selection. The
/// substrate returns vertices in ascending VId order, so identity lookups
/// need no second full-book index. Keep every row: an expected register
/// identity with a missing or authoritative label must still be checked.
struct RegisterRows {
    rows: Vec<VertexRow>,
    by_period: BTreeMap<String, Vec<usize>>,
    candidate_rows_examined: AtomicUsize,
}

impl RegisterRows {
    /// `rows` must be the ascending-VId scan from `Database::vertices`.
    fn from_vertices(rows: Vec<VertexRow>) -> Self {
        let mut by_period: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (index, row) in rows.iter().enumerate() {
            if row.labels.contains(&label::REGISTER)
                && let Some(CanonicalScalar::Text(period)) = prop(row, property::EFFECTIVE_PERIOD)
            {
                by_period
                    .entry(period.as_str().to_string())
                    .or_default()
                    .push(index);
            }
        }
        Self {
            rows,
            by_period,
            candidate_rows_examined: AtomicUsize::new(0),
        }
    }

    fn vertex(&self, vid: VId, examined: &mut usize) -> Option<&VertexRow> {
        self.rows
            .binary_search_by(|row| {
                *examined = examined.saturating_add(1);
                row.vid.cmp(&vid)
            })
            .ok()
            .map(|index| &self.rows[index])
    }

    /// The full-scan predicate, evaluated only at candidate identities and
    /// named registers. Borrow rows so repeated verification does not clone
    /// their property payloads. Sorted output preserves refusal order.
    fn stored(
        &self,
        period: &str,
        expected: &BTreeSet<VId>,
        linked: &BTreeSet<VId>,
    ) -> BTreeMap<VId, &VertexRow> {
        let mut found = BTreeMap::new();
        let mut examined = 0usize;
        for vid in expected {
            if let Some(row) = self.vertex(*vid, &mut examined) {
                found.insert(*vid, row);
            }
        }
        for vid in linked {
            if let Some(row) = self.vertex(*vid, &mut examined)
                && row.labels.contains(&label::REGISTER)
            {
                found.insert(*vid, row);
            }
        }
        for index in self.by_period.get(period).into_iter().flatten() {
            examined = examined.saturating_add(1);
            let row = &self.rows[*index];
            found.insert(row.vid, row);
        }
        // One update per selection, not per binary-search comparison. The
        // shared scan remains Sync, including across async publications.
        let _ = self.candidate_rows_examined.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |count| Some(count.saturating_add(examined)),
        );
        found
    }
}

/// The stored registers a fold of `fold`'s period would write, among
/// `rows`: its cells' identities, and every register linked to or naming
/// the period, including malformed labels, properties and memberships.
fn stored_registers_in<'a, V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: &Fold,
    rows: &'a RegisterRows,
) -> Result<BTreeMap<VId, &'a VertexRow>, RegisterError> {
    let expected: BTreeSet<_> = fold
        .cells
        .iter()
        .chain(fold.pending.iter())
        .map(|c| register_vid(book.book_id, &c.key))
        .collect();
    let linked: BTreeSet<_> = db
        .in_neighbours(
            period_vid(&book.calendar.id, &fold.period),
            relation::IN_PERIOD,
        )?
        .into_iter()
        .collect();
    Ok(rows.stored(&fold.period, &expected, &linked))
}

fn stored_values(row: &VertexRow, pending: bool) -> Result<Option<CellValues>, RegisterError> {
    let (debits, credits, count) = if pending {
        (
            property::DEBITS_PENDING,
            property::CREDITS_PENDING,
            property::PENDING_COUNT,
        )
    } else {
        (
            property::DEBITS_POSTED,
            property::CREDITS_POSTED,
            property::ENTRY_COUNT,
        )
    };
    // Registers written before pending columns existed require a rebuild.
    // Missing columns are drift, never silently assumed to be zero.
    if [debits, credits, count]
        .iter()
        .any(|p| prop(row, *p).is_none())
    {
        return Ok(None);
    }
    let d = bytes(row, debits, "register.debits")?;
    let c = bytes(row, credits, "register.credits")?;
    let n = int(row, count, "register.count")?;
    Ok(
        match (
            <[u8; 16]>::try_from(d),
            <[u8; 16]>::try_from(c),
            u64::try_from(n),
        ) {
            (Ok(d), Ok(c), Ok(n)) => Some((i128::from_le_bytes(d), i128::from_le_bytes(c), n)),
            _ => None,
        },
    )
}

/// Compare current stored cells with the journal at their processed basis,
/// reporting freshness separately. Later postings are lag, not corruption.
/// A headerless cache retains the current-head comparison; no historical
/// prefix is inferred from a contribution watermark or publication sequence.
/// For a checkpoint-backed header, continuation is independently refolded
/// from the journal. Use [`verify_period_with_context`] to additionally
/// validate the backing immutable checkpoint and its fragments.
pub fn verify_period<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
) -> Result<Verification, RegisterError> {
    verify_period_in(&mut Reads::new(db, book, &[period_code]), None, period_code)
}

type Memberships = BTreeMap<VId, Vec<(fgdb_types::EId, VId)>>;

/// Current-projection reads performed during register verification. Scan
/// counters advance at the actual substrate calls and count returned rows,
/// including non-register vertices and non-membership edges. Candidate
/// selection counts row visits after the one-time vertex indexing pass.
/// Historical journal folds, checkpoint loads and point reads are separate
/// work; this is not a count of all work done by verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProjectionReadWork {
    pub vertex_scans: usize,
    pub vertices_read: usize,
    pub edge_scans: usize,
    pub edges_read: usize,
    /// Rows inspected by binary identity lookups and named-period selection;
    /// repeated visits count separately. Index construction is already
    /// represented by `vertices_read`.
    pub candidate_rows_examined: usize,
}

/// What verifying several periods reads of the book, each read once
/// (fa-rbs3). A `&Database` cannot change, so every answer is the one a
/// fresh read gives: the journal is read and decoded once for every prefix
/// that read answers for ([`JournalPrefixes`]), and any other prefix once for
/// every requested period ([`folds_at`]); the current vertices and the edges'
/// period memberships are scanned once, and a prefix's Entry storage rows
/// once while it is in use.
pub(crate) struct Reads<'a, V: asupersync::fs::Vfs + Clone> {
    pub(crate) db: &'a Database<V>,
    pub(crate) book: &'a BookContext,
    periods: BTreeSet<String>,
    journal: Option<JournalPrefixes>,
    folds: BTreeMap<CommitSeq, PeriodFolds>,
    vertices: Option<RegisterRows>,
    memberships: Option<Memberships>,
    entry_rows: BTreeMap<CommitSeq, JournalInventory>,
    retained_lags: RetainedEntryLags,
    projection_work: ProjectionReadWork,
}

impl<'a, V: asupersync::fs::Vfs + Clone> Reads<'a, V> {
    pub(crate) fn new(db: &'a Database<V>, book: &'a BookContext, periods: &[&str]) -> Self {
        Self {
            db,
            book,
            periods: periods.iter().map(|period| (*period).to_string()).collect(),
            journal: None,
            folds: BTreeMap::new(),
            vertices: None,
            memberships: None,
            entry_rows: BTreeMap::new(),
            retained_lags: RetainedEntryLags::default(),
            projection_work: ProjectionReadWork::default(),
        }
    }

    /// `fold_period_at(db, book, period, Some(seq))`, exactly.
    pub(crate) fn fold_at(&mut self, period: &str, seq: CommitSeq) -> Result<Fold, RegisterError> {
        let (db, book) = (self.db, self.book);
        if !self.periods.contains(period) {
            return fold_period_at(db, book, period, Some(seq));
        }
        let folds = self.folds.entry(seq).or_default();
        if !folds.contains_key(period) {
            let journal = self.journal.get_or_insert_with(|| {
                JournalPrefixes::new(highest_basis(db, book, &self.periods))
            });
            let shorter = seq < journal.longest;
            let read = journal.up_to(db, book, seq);
            // Periods usually share the longest prefix, and those that share
            // a prefix read for itself must not read it again: both are
            // folded for all of them. A shorter one is a checkpoint's.
            let periods = if shorter && read.is_some() {
                BTreeSet::from([period])
            } else {
                self.periods.iter().map(String::as_str).collect()
            };
            folds.extend(folds_at(db, book, &periods, seq, read));
        }
        if let Some(Ok((fold, _))) = folds.get(period) {
            return Ok(fold.clone());
        }
        match folds.remove(period) {
            Some(Err(error)) => Err(error),
            _ => fold_period_at(db, book, period, Some(seq)),
        }
    }

    /// The indexed current vertices, shared by maintenance-state and cell checks.
    fn current_vertices(&mut self) -> Result<&RegisterRows, RegisterError> {
        if self.vertices.is_none() {
            self.projection_work.vertex_scans = self.projection_work.vertex_scans.saturating_add(1);
            let rows = fa_journal::op_witness::vertices(self.db)?;
            self.projection_work.vertices_read = self
                .projection_work
                .vertices_read
                .saturating_add(rows.len());
            self.vertices = Some(RegisterRows::from_vertices(rows));
        }
        self.vertices
            .as_ref()
            .ok_or_else(|| KernelError::Corrupt("the current vertices were not read".into()).into())
    }

    /// The current vertices and the edges' period memberships. Edges remain
    /// lazy so a broken header or cell digest retains its existing refusal
    /// without introducing a read of unrelated edge history first.
    fn scans(&mut self) -> Result<(&RegisterRows, &Memberships), RegisterError> {
        self.current_vertices()?;
        if self.memberships.is_none() {
            self.projection_work.edge_scans = self.projection_work.edge_scans.saturating_add(1);
            let edges = fa_journal::op_witness::edges(self.db)?;
            self.projection_work.edges_read =
                self.projection_work.edges_read.saturating_add(edges.len());
            self.memberships = Some(period_memberships(&edges));
        }
        match (&self.vertices, &self.memberships) {
            (Some(rows), Some(memberships)) => Ok((rows, memberships)),
            _ => Err(KernelError::Corrupt("a book scan was not read".into()).into()),
        }
    }

    /// Read and retain the Entry roots and immutable backing fragments at `seq`
    /// unless they are held. Rows are the book's size, so at most the head's
    /// and one other prefix's are held: a book's periods usually share one basis.
    fn load_entry_rows(
        &mut self,
        cx: Option<&QueryCx>,
        seq: CommitSeq,
        head: CommitSeq,
    ) -> Result<(), RegisterError> {
        if self.entry_rows.contains_key(&seq) {
            return Ok(());
        }
        if seq != head {
            self.entry_rows.retain(|at, _| *at == head);
        }
        let rows = journal_inventory(self.db, cx, seq)?;
        self.entry_rows.insert(seq, rows);
        Ok(())
    }

    fn entry_rows(&self, seq: CommitSeq) -> Result<&JournalInventory, RegisterError> {
        self.entry_rows.get(&seq).ok_or_else(|| {
            KernelError::Corrupt("a prefix's entry rows were not read".into()).into()
        })
    }
}

fn verify_period_in<V: asupersync::fs::Vfs + Clone>(
    reads: &mut Reads<'_, V>,
    cx: Option<&QueryCx>,
    period_code: &str,
) -> Result<Verification, RegisterError> {
    let (db, book) = (reads.db, reads.book);
    let head = db.frontier()?;
    let (through, state_error) = maintainer::verify_state_in(reads, cx, period_code)?;
    let basis = through.unwrap_or(head);
    let fold = reads.fold_at(period_code, basis)?;
    let (rows, memberships) = reads.scans()?;
    let mut result = verify_projection_in(db, book, &fold, rows, memberships)?;
    let has_stored_cells = !stored_registers_in(db, book, &fold, rows)?.is_empty();
    let uninitialized = through.is_none() && state_error.is_none() && !has_stored_cells;
    if let Some(error) = state_error {
        result.projection_errors.push(error);
    }
    if through.is_none() && has_stored_cells {
        result
            .projection_errors
            .push("stored register cells have no valid maintenance header".into());
    }
    if uninitialized {
        // Nothing was ever materialized: no stored cell exists to disagree
        // with the refold, so the refold's cells are unread work, not drift
        // (the fa-q2z rule that lag is never corruption, at its extreme). A
        // header without cells, or cells without a header, stays corruption.
        result.drift.clear();
        result.pending_drift.clear();
        result.cells_checked = 0;
        reads.load_entry_rows(cx, head, head)?;
        result.lag_entries = reads.entry_rows(head)?.entry_count;
    } else {
        let folded_legs: u64 = fold
            .cells
            .iter()
            .chain(fold.pending.iter())
            .map(|c| c.entry_count)
            .sum();
        fa_journal::op_witness::record_verify_cell_reads(
            u32::try_from(result.cells_checked).unwrap_or(u32::MAX),
            u32::try_from(folded_legs).unwrap_or(u32::MAX),
        );
    }
    let retained_lag = if basis < head {
        reads.retained_lags.count(db, cx, basis, head)?
    } else {
        None
    };
    if let Some(lag) = retained_lag {
        result.lag_entries = lag;
    } else if basis < head {
        reads.load_entry_rows(cx, basis, head)?;
        reads.load_entry_rows(cx, head, head)?;
        let before = reads.entry_rows(basis)?;
        let current = reads.entry_rows(head)?;
        let (lag, findings) = compare_journal_inventories(cx, before, current, basis)?;
        result.lag_entries = lag;
        result.projection_errors.extend(findings);
    }
    result.stale = result.lag_entries != 0;
    result.cache_status = if uninitialized {
        CacheStatus::Uninitialized
    } else if result.is_green() {
        result.verified_through = through;
        CacheStatus::Verified
    } else {
        CacheStatus::Corrupt
    };
    Ok(result)
}

/// Immutable Entry roots and their backing rows at one selected snapshot.
/// Storage fragments participate in prefix integrity but never add Entry lag.
struct JournalInventory {
    rows: BTreeMap<VId, VertexRow>,
    entry_count: usize,
}

fn is_entry_storage(row: &VertexRow) -> bool {
    row.labels.contains(&label::ENTRY) || row.labels.contains(&label::ENTRY_FRAGMENT)
}

fn same_entry_storage(before: &VertexRow, now: &VertexRow) -> bool {
    now.created_at == before.created_at && now.labels == before.labels && now.props == before.props
}

fn journal_inventory<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    at: CommitSeq,
) -> Result<JournalInventory, RegisterError> {
    let mut rows = BTreeMap::new();
    let mut entry_count = 0usize;
    for row in fa_journal::op_witness::vertices_at(db, at)? {
        report_checkpoint(cx)?;
        if is_entry_storage(&row) {
            if row.labels.contains(&label::ENTRY) {
                entry_count = entry_count.checked_add(1).ok_or(RegisterError::Overflow)?;
            }
            rows.insert(row.vid, row);
        }
    }
    Ok(JournalInventory { rows, entry_count })
}

fn push_entry_storage_findings(findings: &mut Vec<String>, row: &VertexRow, detail: &str) {
    if row.labels.contains(&label::ENTRY) {
        findings.push(format!("journal entry {:032x} {detail}", row.vid.0));
    }
    if row.labels.contains(&label::ENTRY_FRAGMENT) {
        findings.push(format!(
            "journal entry fragment {:032x} {detail}",
            row.vid.0
        ));
    }
}

fn compare_journal_inventories(
    cx: Option<&QueryCx>,
    before: &JournalInventory,
    current: &JournalInventory,
    basis: CommitSeq,
) -> Result<(usize, Vec<String>), RegisterError> {
    let mut findings = Vec::new();
    let mut lag = 0usize;
    for (vid, row) in &before.rows {
        report_checkpoint(cx)?;
        if current
            .rows
            .get(vid)
            .is_none_or(|now| !same_entry_storage(row, now))
        {
            push_entry_storage_findings(
                &mut findings,
                row,
                "changed or disappeared after the checked prefix",
            );
        }
    }
    for row in current.rows.values() {
        report_checkpoint(cx)?;
        // A changed version of an existing identity is drift. Only a new
        // Entry identity increases lag.
        if before.rows.contains_key(&row.vid) {
            continue;
        }
        if row.created_at <= basis {
            push_entry_storage_findings(
                &mut findings,
                row,
                "appeared with a creation sequence inside the checked prefix",
            );
        } else if row.labels.contains(&label::ENTRY) {
            lag = lag.checked_add(1).ok_or(RegisterError::Overflow)?;
        }
    }
    Ok((lag, findings))
}

/// A cohort shares one immutable database observation. Book-wide birth counts
/// depend on the two frontiers, so periods with the same processed cursor can
/// reuse the result. Cache an unavailable suffix too, without caching errors.
#[derive(Default)]
struct RetainedEntryLags(BTreeMap<(CommitSeq, CommitSeq), Option<usize>>);

impl RetainedEntryLags {
    fn count<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        cx: Option<&QueryCx>,
        from: CommitSeq,
        at: CommitSeq,
    ) -> Result<Option<usize>, RegisterError> {
        report_checkpoint(cx)?;
        match self.0.entry((from, at)) {
            btree_map::Entry::Occupied(entry) => Ok(*entry.get()),
            btree_map::Entry::Vacant(entry) => {
                Ok(*entry.insert(retained_entry_lag(db, cx, from, at)?))
            }
        }
    }
}

/// Both register verifiers count book-wide Entry births, including controls
/// and staged migration entries. A contiguous native delta enumerates every
/// identity whose Entry membership or version could have changed. Compare
/// those identities at the two selected snapshots. A rewritten/disappeared
/// prefix Entry, unfamiliar delta or unavailable suffix leaves the full
/// inventory comparison responsible for the original diagnostic.
fn retained_entry_lag<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    from: CommitSeq,
    at: CommitSeq,
) -> Result<Option<usize>, RegisterError> {
    use fgdb_delta_types::{DeltaRow, ElementId};

    if from == at {
        return Ok(Some(0));
    }
    let batches = match db.delta_since(from) {
        Ok(batches) => batches,
        Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut cursor = from;
    let mut touched = BTreeSet::new();
    for batch in batches.take_while(|batch| batch.commit_seq() <= at) {
        if cursor.0.checked_add(1) != Some(batch.commit_seq().0) {
            return Ok(None);
        }
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                report_checkpoint(cx)?;
                match row {
                    DeltaRow::CreateVertex { vid, labels, .. } => {
                        if labels.contains(&label::ENTRY) || labels.contains(&label::ENTRY_FRAGMENT)
                        {
                            touched.insert(*vid);
                        }
                    }
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    }
                    | DeltaRow::LabelMembership { vid, .. }
                    | DeltaRow::DeleteVertex { vid, .. } => {
                        touched.insert(*vid);
                    }
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    } => {}
                    _ => return Ok(None),
                }
            }
        }
        cursor = batch.commit_seq();
    }
    if cursor != at {
        return Ok(None);
    }
    let mut lag = 0usize;
    for vid in touched {
        report_checkpoint(cx)?;
        let entry_at = |seq| {
            fa_journal::op_witness::vertex_at(db, vid, seq).map(|row| row.filter(is_entry_storage))
        };
        match (entry_at(from)?, entry_at(at)?) {
            (Some(before), Some(now)) if same_entry_storage(&before, &now) => {}
            (None, Some(now)) if now.created_at > from => {
                if now.labels.contains(&label::ENTRY) {
                    lag = lag.checked_add(1).ok_or(RegisterError::Overflow)?;
                }
            }
            (None, None) => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(lag))
}

/// One read of the journal that also answers for the shorter prefixes it
/// contains unchanged.
///
/// A vertex row carries the commit that gave it its present content. A prefix
/// therefore equals the longer one's entries recorded up to it, unless a
/// commit between the two changed or removed an entry, or moved a migration
/// run, which decides whether its entries count ([`settled_since`]). Where
/// the retained commits do not exclude that, the caller reads the prefix
/// itself: a finding never rests on an assumption about the journal.
pub(crate) struct JournalPrefixes {
    longest: CommitSeq,
    settled: Option<CommitSeq>,
    /// `Some(None)` once the read failed: the literal read of each prefix
    /// then decides which error, if any, that prefix has.
    entries: Option<Option<Vec<(VId, Entry, CommitSeq)>>>,
}

impl JournalPrefixes {
    pub(crate) fn new(longest: CommitSeq) -> Self {
        Self {
            longest,
            settled: None,
            entries: None,
        }
    }

    /// Exactly [`entries_at`] of `seq`, or `None` where this read does not
    /// answer for it.
    pub(crate) fn up_to<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        book: &BookContext,
        seq: CommitSeq,
    ) -> Option<&[(VId, Entry, CommitSeq)]> {
        let longest = self.longest;
        if seq > longest {
            return None;
        }
        if seq < longest {
            let settled = *self.settled.get_or_insert_with(|| {
                settled_since(db, longest).ok().flatten().unwrap_or(longest)
            });
            if seq < settled {
                return None;
            }
        }
        let entries = self
            .entries
            .get_or_insert_with(|| entries_at(db, book, longest).ok())
            .as_deref()?;
        let recorded = entries.partition_point(|(_, _, created_at)| *created_at <= seq);
        entries.get(..recorded)
    }
}

/// The highest prefix verifying `periods` folds: each period's maintenance
/// cursor, or the head for a period without a readable one. Without a head
/// nothing is shared, and the prefixes' own reads report why.
fn highest_basis<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &BTreeSet<String>,
) -> CommitSeq {
    let Ok(head) = db.frontier() else {
        return CommitSeq(0);
    };
    periods
        .iter()
        .map(|period| {
            maintainer::cursor(db, book, period)
                .ok()
                .flatten()
                .map_or(head, |cursor| cursor.min(head))
        })
        .max()
        .unwrap_or(head)
}

/// The first sequence after which no commit through `at` changed, relabelled
/// or deleted an Entry or one of its fragments, or touched a migration run.
/// `None` when the retained commits do not reach `at` without a gap or hold a
/// kind of change this does not know.
fn settled_since<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<Option<CommitSeq>, RegisterError> {
    use fgdb_delta_types::{DeltaRow, ElementId, LabelId};

    let is_run =
        |name: &LabelId| *name == label::MIGRATION_RUN || *name == label::MIGRATION_RUN_FRAGMENT;
    let floor = db.delta_index()?.retained_after_commit_seq();
    let mut settled = floor;
    let mut cursor = floor;
    // Changed vertices that are neither: maintenance rewrites the same cells
    // again and again, and only a new label can make one matter.
    let mut others = BTreeSet::new();
    for batch in db
        .delta_since(floor)?
        .take_while(|batch| batch.commit_seq() <= at)
    {
        let seq = batch.commit_seq();
        if cursor.0.checked_add(1) != Some(seq.0) {
            return Ok(None);
        }
        let mut born = BTreeSet::new();
        let mut changed = BTreeSet::new();
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                match row {
                    DeltaRow::CreateVertex { vid, labels, .. } => {
                        born.insert(*vid);
                        if labels.iter().any(is_run) {
                            settled = seq;
                        }
                    }
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    } => {
                        changed.insert(*vid);
                    }
                    DeltaRow::LabelMembership { vid, .. } | DeltaRow::DeleteVertex { vid, .. } => {
                        others.remove(vid);
                        changed.insert(*vid);
                    }
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    } => {}
                    _ => return Ok(None),
                }
            }
        }
        for vid in changed.difference(&others).copied().collect::<Vec<_>>() {
            // What a commit creates is new after it, whatever else the commit
            // does to it; what it changes was there before.
            let new = born.contains(&vid);
            let matters_at = |side| -> Result<bool, RegisterError> {
                Ok(fa_journal::op_witness::vertex_at(db, vid, side)?
                    .is_some_and(|row| is_entry_storage(&row) || row.labels.iter().any(is_run)))
            };
            let matters = matters_at(cursor)? || (!new && matters_at(seq)?);
            if matters {
                settled = seq;
            } else if !new {
                others.insert(vid);
            }
        }
        cursor = seq;
    }
    Ok((cursor == at).then_some(settled))
}

/// Verify the maintained cells and every checkpoint reachable from their
/// current checkpoint pointer. Each snapshot is independently refolded from
/// immutable journal entries at its own processed prefix; intact checksums
/// alone do not establish that a cache contains the right amounts or history.
///
/// A broken checkpoint chain is reported as projection drift. Verification
/// never edits checkpoints or the journal; explicit rebuilding replaces the
/// damaged derived chain with a fresh independently computed snapshot.
pub fn verify_period_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period_code: &str,
) -> Result<Verification, RegisterError> {
    verify_period_with_context_in(&mut Reads::new(db, book, &[period_code]), cx, period_code)
}

/// [`verify_period_with_context`] for each of `periods`, in order, from one
/// shared read of the book ([`Reads`], fa-rbs3): each result is the one
/// verifying that period alone returns, and the results stop after the
/// first error, as a loop over the periods stops.
pub fn verify_periods_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[&str],
) -> Vec<Result<Verification, RegisterError>> {
    verify_periods_with_context_counted(db, cx, book, periods).0
}

/// [`verify_periods_with_context`] with the current-projection scan work
/// performed by its maintenance-state and cell verification. Results and
/// first-error behavior are identical; counters also cover work completed
/// before an error. No register or journal object is changed.
pub fn verify_periods_with_context_counted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[&str],
) -> (Vec<Result<Verification, RegisterError>>, ProjectionReadWork) {
    let mut reads = Reads::new(db, book, periods);
    let mut results = Vec::with_capacity(periods.len());
    for period in periods {
        let result = verify_period_with_context_in(&mut reads, cx, period);
        let failed = result.is_err();
        results.push(result);
        if failed {
            break;
        }
    }
    reads.projection_work.candidate_rows_examined = reads.vertices.as_ref().map_or(0, |rows| {
        rows.candidate_rows_examined.load(Ordering::Relaxed)
    });
    (results, reads.projection_work)
}

fn verify_period_with_context_in<V: asupersync::fs::Vfs + Clone>(
    reads: &mut Reads<'_, V>,
    cx: &QueryCx,
    period_code: &str,
) -> Result<Verification, RegisterError> {
    let (db, book) = (reads.db, reads.book);
    let mut result = verify_period_in(reads, Some(cx), period_code)?;
    let at = db.frontier()?;
    let mut next = match checkpoint::load_latest(db, cx, book, period_code, at) {
        Ok(value) => value,
        Err(RegisterError::ProjectionDrift(message))
        | Err(RegisterError::Kernel(KernelError::Corrupt(message))) => {
            result
                .projection_errors
                .push(format!("register checkpoint chain: {message}"));
            None
        }
        Err(error) => return Err(error),
    };
    let mut visited = BTreeSet::new();
    while let Some(snapshot) = next {
        if !visited.insert(snapshot.body_digest) {
            result
                .projection_errors
                .push("register checkpoint chain repeats a snapshot".into());
            break;
        }
        let truth = reads.fold_at(period_code, snapshot.through)?;
        if snapshot.fold != truth {
            result.projection_errors.push(format!(
                "register checkpoint at {} disagrees with its independently refolded journal prefix",
                snapshot.through.0,
            ));
        }
        next = match snapshot.previous {
            None => None,
            Some(previous) if previous.through >= snapshot.through => {
                result
                    .projection_errors
                    .push("register checkpoint predecessors are not strictly earlier".into());
                break;
            }
            Some(previous) => match checkpoint::load(db, cx, book, period_code, previous, at) {
                Ok(value) => Some(value),
                Err(RegisterError::ProjectionDrift(message))
                | Err(RegisterError::Kernel(KernelError::Corrupt(message))) => {
                    result
                        .projection_errors
                        .push(format!("register checkpoint chain: {message}"));
                    break;
                }
                Err(error) => return Err(error),
            },
        };
    }
    if !result.is_green() {
        result.cache_status = CacheStatus::Corrupt;
        result.verified_through = None;
    }
    Ok(result)
}

/// Verify the fold's stored projection against `rows`, the book's indexed current
/// vertices, and `memberships`, its period memberships ([`period_memberships`]).
fn verify_projection_in<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: &Fold,
    rows: &RegisterRows,
    memberships: &Memberships,
) -> Result<Verification, RegisterError> {
    let period_code = &fold.period;
    let mut drift = Vec::new();
    let mut pending_drift = Vec::new();
    let mut projection_errors = Vec::new();
    let mut candidates = stored_registers_in(db, book, fold, rows)?;
    let pvid = period_vid(&book.calendar.id, period_code);
    let linked: BTreeSet<_> = db
        .in_neighbours(pvid, relation::IN_PERIOD)?
        .into_iter()
        .collect();
    let mut stored_digest: Option<Option<[u8; 32]>> = None;
    let columns = fold_columns(fold);
    for (key, (posted, pending)) in &columns {
        let rvid = register_vid(book.book_id, key);
        let (stored, stored_pending) = match candidates.remove(&rvid) {
            None => (None, None),
            Some(row) => {
                let metadata_ok = row.labels == vec![label::REGISTER]
                    && bytes(row, property::BOOK_ID, "register.book_id")? == book.book_id.0
                    && bytes(row, property::ACCOUNT_REF, "register.account_ref")?
                        == key.account.0.to_le_bytes()
                    && int(row, property::UNIT_ID, "register.unit_id")? == i64::from(key.unit_id)
                    && text(row, property::EFFECTIVE_PERIOD, "register.period")? == fold.period
                    && u64::try_from(int(row, property::WATERMARK, "register.watermark")?).ok()
                        == Some(fold.watermark.map_or(0, |s| s.0))
                    && linked.contains(&rvid)
                    && !memberships
                        .get(&rvid)
                        .is_some_and(|m| m.iter().any(|(_, dst)| *dst != pvid));
                if !metadata_ok {
                    projection_errors.push(format!("register {:032x}: identity, metadata, watermark or period membership disagrees", rvid.0));
                }
                let digest = match prop(row, property::FA_FOLD_DIGEST) {
                    Some(CanonicalScalar::Bytes(b)) if b.len() == 32 => {
                        let mut d = [0u8; 32];
                        d.copy_from_slice(b.as_slice());
                        Some(d)
                    }
                    _ => None,
                };
                stored_digest = Some(match stored_digest {
                    None => digest,
                    Some(prev) if prev == digest => digest,
                    Some(_) => None,
                });
                (stored_values(row, false)?, stored_values(row, true)?)
            }
        };
        if stored != Some(*posted) {
            drift.push(Drift {
                key: (*key).clone(),
                stored,
                refolded: *posted,
            });
        }
        if stored_pending != Some(*pending) {
            pending_drift.push(Drift {
                key: (*key).clone(),
                stored: stored_pending,
                refolded: *pending,
            });
        }
    }
    let cells_checked = columns.len() + candidates.len();
    for row in candidates.values() {
        let account: [u8; 16] = bytes(row, property::ACCOUNT_REF, "register.account_ref")?
            .try_into()
            .map_err(|_| KernelError::Corrupt("register.account_ref".into()))?;
        let unit_id = u32::try_from(int(row, property::UNIT_ID, "register.unit_id")?)
            .map_err(|_| KernelError::Corrupt("register.unit_id".into()))?;
        let key = CellKey {
            account: VId(u128::from_le_bytes(account)),
            unit_id,
            period: fold.period.clone(),
        };
        drift.push(Drift {
            key: key.clone(),
            stored: stored_values(row, false)?,
            refolded: (0, 0, 0),
        });
        pending_drift.push(Drift {
            key,
            stored: stored_values(row, true)?,
            refolded: (0, 0, 0),
        });
        projection_errors.push(format!("unexpected register {:032x}", row.vid.0));
    }
    Ok(Verification {
        period: period_code.to_string(),
        cache_status: CacheStatus::Uninitialized,
        verified_through: None,
        stale: false,
        lag_entries: 0,
        cells_checked,
        drift,
        pending_drift,
        projection_errors,
        refold_digest: fold.fold_digest,
        stored_digest: stored_digest.flatten(),
    })
}

/// One trial-balance row: an account in one unit over the selected periods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TbRow {
    pub account: VId,
    pub code: String,
    pub name: String,
    pub account_type: AccountType,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
    pub debits_pending: i128,
    pub credits_pending: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialBalance {
    pub periods: Vec<String>,
    /// The actual fixed snapshot used, including when the caller requested HEAD.
    pub known_at: CommitSeq,
    /// Inclusive stock cutoff; absent for an explicit period-activity report.
    pub effective_through: Option<DateDay>,
    pub activity: bool,
    pub rows: Vec<TbRow>,
    /// Per unit: (debits, credits).
    pub unit_totals: BTreeMap<u32, (i128, i128)>,
    pub pending_unit_totals: BTreeMap<u32, (i128, i128)>,
}

impl TrialBalance {
    /// The versioned, exact report output bound by replay certificates. Amounts
    /// remain integer mantissas and unit IDs; presentation is not an input to
    /// the fold. The certificate separately binds the unit and symbol registries.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(b"fa:trial-balance:v1")
            .list(&self.periods, |w, p| {
                w.str(p);
            })
            .u64(self.known_at.0)
            .opt(self.effective_through.as_ref(), |w, d| {
                w.i32(d.0);
            })
            .bool(self.activity)
            .list(&self.rows, |w, r| {
                w.u128(r.account.0)
                    .str(&r.code)
                    .str(&r.name)
                    .u8(r.account_type.0)
                    .u32(r.unit_id)
                    .i128(r.debits)
                    .i128(r.credits)
                    .i128(r.debits_pending)
                    .i128(r.credits_pending);
            });
        for totals in [&self.unit_totals, &self.pending_unit_totals] {
            let ordered: Vec<_> = totals.iter().collect();
            w.list(&ordered, |w, (unit, (debits, credits))| {
                w.u32(**unit).i128(*debits).i128(*credits);
            });
        }
        w.finish()
    }

    /// Decode a [`TrialBalance`] from its canonical bytes (`fa:trial-balance:v1`).
    pub fn decode(bytes: &[u8]) -> Result<Self, fa_model::DecodeError> {
        const MAGIC: &[u8; 19] = b"fa:trial-balance:v1";
        let mut r = fa_model::Reader::new(bytes);
        let magic: [u8; 19] = r.fixed("trial_balance.magic")?;
        if &magic != MAGIC {
            return Err(r.invalid("trial_balance.magic"));
        }
        let periods = r.list(65_536, "trial_balance.periods", |r| {
            Ok(r.str(128, "trial_balance.period")?.to_string())
        })?;
        let known_at = CommitSeq(r.u64("trial_balance.known_at")?);
        let effective_through = r.opt("trial_balance.effective_through", |r| {
            Ok(DateDay(r.i32("trial_balance.effective_day")?))
        })?;
        let activity = r.bool("trial_balance.activity")?;
        let rows = r.list(65_536, "trial_balance.rows", |r| {
            Ok(TbRow {
                account: VId(r.u128("tb_row.account")?),
                code: r.str(64, "tb_row.code")?.to_string(),
                name: r.str(256, "tb_row.name")?.to_string(),
                account_type: AccountType(r.u8("tb_row.account_type")?),
                unit_id: r.u32("tb_row.unit_id")?,
                debits: r.i128("tb_row.debits")?,
                credits: r.i128("tb_row.credits")?,
                debits_pending: r.i128("tb_row.debits_pending")?,
                credits_pending: r.i128("tb_row.credits_pending")?,
            })
        })?;
        let read_totals = |r: &mut fa_model::Reader<'_>,
                           label: &'static str|
         -> Result<BTreeMap<u32, (i128, i128)>, fa_model::DecodeError> {
            let items = r.list(1024, label, |r| {
                let u = r.u32("tb_total.unit")?;
                let d = r.i128("tb_total.debits")?;
                let c = r.i128("tb_total.credits")?;
                Ok((u, (d, c)))
            })?;
            let mut map = BTreeMap::new();
            for (u, pair) in items {
                if map.insert(u, pair).is_some() {
                    return Err(r.invalid(label));
                }
            }
            Ok(map)
        };
        let unit_totals = read_totals(&mut r, "trial_balance.unit_totals")?;
        let pending_unit_totals = read_totals(&mut r, "trial_balance.pending_unit_totals")?;
        r.finish()?;
        Ok(Self {
            periods,
            known_at,
            effective_through,
            activity,
            rows,
            unit_totals,
            pending_unit_totals,
        })
    }

    /// FA-INV-01 at the register level: every monetary unit's debits equal its
    /// credits (`Memo` and `Statistical` accounts sit outside monetary footing).
    #[must_use]
    pub fn is_balanced(&self) -> bool {
        self.unit_totals
            .values()
            .chain(self.pending_unit_totals.values())
            .all(|(d, c)| d == c)
    }
}

/// A lossless precision-version scale conversion applied when a figure spans
/// multiple precision versions of the same unit, as a trial balance or a
/// remeasurement can (plan §4.4, `FA-INV-02.unit-version`, bead `fa-thp`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitVersionConversion {
    pub from_unit: fa_money::UnitId,
    pub from_code: String,
    pub from_version: u16,
    pub from_scale: u8,
    pub to_unit: fa_money::UnitId,
    pub to_version: u16,
    pub to_scale: u8,
    pub factor: i128,
    pub law: &'static str,
    pub effective_from: DateDay,
    pub control_entry: VId,
}

impl UnitVersionConversion {
    /// The journaled conversion of amounts in `from` into `to`, a later
    /// precision version of the same unit.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Overflow`] when no journaled cutover leads from `from`
    /// up to `to`, or when the factor does not fit an `i128`.
    pub fn between(
        evolution: &fa_journal::UnitEvolutionState,
        from: fa_money::UnitId,
        to: fa_money::UnitId,
    ) -> Result<Self, RegisterError> {
        let unit = |id: fa_money::UnitId| {
            evolution
                .units
                .get(id)
                .ok_or_else(|| KernelError::Corrupt(format!("missing unit id {}", id.0)))
        };
        let (from_unit, to_unit) = (unit(from)?, unit(to)?);
        let (factor, steps) = evolution
            .scale_chain(from, to)
            .ok_or(RegisterError::Overflow)?;
        let (Some(first_step), Some(last_step)) = (steps.first(), steps.last()) else {
            return Err(KernelError::Corrupt("non-trivial scale chain had no steps".into()).into());
        };
        Ok(Self {
            from_unit: from,
            from_code: from_unit.code.clone(),
            from_version: from_unit.version,
            from_scale: from_unit.scale,
            to_unit: to,
            to_version: to_unit.version,
            to_scale: to_unit.scale,
            factor,
            law: last_step.law.name(),
            effective_from: first_step.effective_from,
            control_entry: last_step.control_entry,
        })
    }
}

/// Fold trial-balance rows that span multiple precision versions of the same
/// unit (for example, historical `USD@v0` at scale 2 plus post-cutover
/// `USD@v1` at scale 4 in a cumulative stock trial balance) into the highest
/// present version using the journaled lossless `ScaleConversionLaw`
/// (`ExactPowerOfTen`).
///
/// Single-version trial balances (such as historical pre-cutover reports that
/// contain only `USD@v0`) are never rescaled and return an empty conversion
/// list, preserving historical mantissas and canonical bytes bit-for-bit.
pub fn consolidate_trial_balance_unit_versions(
    tb: &mut TrialBalance,
    evolution: &fa_journal::UnitEvolutionState,
) -> Result<Vec<UnitVersionConversion>, RegisterError> {
    if evolution.cutovers.is_empty() {
        return Ok(Vec::new());
    }
    let mut present: BTreeSet<fa_money::UnitId> = BTreeSet::new();
    for row in &tb.rows {
        present.insert(fa_money::UnitId(row.unit_id));
    }
    for &u in tb.unit_totals.keys().chain(tb.pending_unit_totals.keys()) {
        present.insert(fa_money::UnitId(u));
    }
    let chain_root = |mut u: fa_money::UnitId| {
        while let Some(&pred) = evolution.predecessor_of.get(&u) {
            u = pred;
        }
        u
    };
    let mut by_chain: BTreeMap<fa_money::UnitId, Vec<fa_money::UnitId>> = BTreeMap::new();
    for u in present {
        by_chain.entry(chain_root(u)).or_default().push(u);
    }

    let mut mapping: BTreeMap<u32, (u32, i128)> = BTreeMap::new();
    let mut conversions: Vec<UnitVersionConversion> = Vec::new();

    for members in by_chain.into_values() {
        if members.len() < 2 {
            continue;
        }
        let Some(&target_id) = members
            .iter()
            .max_by_key(|u| evolution.units.get(**u).map_or(0, |unit| unit.version))
        else {
            continue;
        };
        for from_id in members {
            if from_id == target_id {
                continue;
            }
            let conversion = UnitVersionConversion::between(evolution, from_id, target_id)?;
            mapping.insert(from_id.0, (target_id.0, conversion.factor));
            conversions.push(conversion);
        }
    }

    if mapping.is_empty() {
        return Ok(Vec::new());
    }

    let scale_val = |v: i128, factor: i128| v.checked_mul(factor).ok_or(RegisterError::Overflow);

    let mut merged_rows: BTreeMap<(VId, u32), TbRow> = BTreeMap::new();
    for row in tb.rows.drain(..) {
        let (unit_id, factor) = mapping
            .get(&row.unit_id)
            .copied()
            .unwrap_or((row.unit_id, 1));
        let debits = scale_val(row.debits, factor)?;
        let credits = scale_val(row.credits, factor)?;
        let debits_pending = scale_val(row.debits_pending, factor)?;
        let credits_pending = scale_val(row.credits_pending, factor)?;
        match merged_rows.entry((row.account, unit_id)) {
            btree_map::Entry::Vacant(slot) => {
                slot.insert(TbRow {
                    account: row.account,
                    code: row.code,
                    name: row.name,
                    account_type: row.account_type,
                    unit_id,
                    debits,
                    credits,
                    debits_pending,
                    credits_pending,
                });
            }
            btree_map::Entry::Occupied(mut slot) => {
                let existing = slot.get_mut();
                existing.debits = existing
                    .debits
                    .checked_add(debits)
                    .ok_or(RegisterError::Overflow)?;
                existing.credits = existing
                    .credits
                    .checked_add(credits)
                    .ok_or(RegisterError::Overflow)?;
                existing.debits_pending = existing
                    .debits_pending
                    .checked_add(debits_pending)
                    .ok_or(RegisterError::Overflow)?;
                existing.credits_pending = existing
                    .credits_pending
                    .checked_add(credits_pending)
                    .ok_or(RegisterError::Overflow)?;
            }
        }
    }
    let mut rows: Vec<TbRow> = merged_rows.into_values().collect();
    rows.sort_by(|a, b| a.code.cmp(&b.code).then(a.unit_id.cmp(&b.unit_id)));
    tb.rows = rows;

    let merge_totals = |totals: &mut BTreeMap<u32, (i128, i128)>| -> Result<(), RegisterError> {
        let old = std::mem::take(totals);
        for (u, (d, c)) in old {
            let (target_u, factor) = mapping.get(&u).copied().unwrap_or((u, 1));
            let sd = scale_val(d, factor)?;
            let sc = scale_val(c, factor)?;
            let entry = totals.entry(target_u).or_insert((0, 0));
            entry.0 = entry.0.checked_add(sd).ok_or(RegisterError::Overflow)?;
            entry.1 = entry.1.checked_add(sc).ok_or(RegisterError::Overflow)?;
        }
        Ok(())
    };
    merge_totals(&mut tb.unit_totals)?;
    merge_totals(&mut tb.pending_unit_totals)?;

    conversions.sort_by_key(|c| (c.from_unit.0, c.to_unit.0));
    Ok(conversions)
}

/// Balances from inception through the latest selected period's inclusive end
/// (`fa-a57x`: stock and flow accounts fold inception-to-date so unclosed
/// prior-year nominal balances preserve `debits == credits` until `YearEndClose`
/// moves them to equity; `Memo` and `Statistical` accounts appear in `rows` and
/// are excluded from monetary `unit_totals` / `pending_unit_totals`).
/// Period activity is available explicitly through [`period_activity`].
pub fn trial_balance<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
) -> Result<TrialBalance, RegisterError> {
    trial_balance_at(db, book, periods, None)
}

pub fn trial_balance_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    trial_balance_filtered(db, book, periods, known_at, None)
}

/// Literal trial balance with caller query-context cancellation checkpoints
/// (`fa-zc5w`). Produces the exact same [`TrialBalance`] as [`trial_balance_at`].
pub fn trial_balance_at_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    trial_balance_filtered_with_context(db, Some(cx), book, periods, known_at, None)
}

fn trial_balance_filtered<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    filter: Option<&DimensionFilter>,
) -> Result<TrialBalance, RegisterError> {
    trial_balance_filtered_with_context(db, None, book, periods, known_at, filter)
}

fn trial_balance_filtered_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    filter: Option<&DimensionFilter>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(cx)?;
    let seq = resolve_known_at(db, known_at)?;
    let selected = select_periods(db, book, periods, seq)?;
    let mut through = None;
    for p in &selected {
        report_checkpoint(cx)?;
        let end = period_at(db, book, p, seq)?
            .end
            .0
            .checked_sub(1)
            .ok_or_else(|| KernelError::Corrupt("period end underflow".into()))?;
        through = Some(through.map_or(DateDay(end), |d: DateDay| d.max(DateDay(end))));
    }
    report_at(db, cx, book, selected, seq, None, through, &[], filter)
}

/// How a trial balance at its selected snapshot was served (plan §17: a balance
/// read states whether maintained cells answered it and how long its tail
/// was).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Served {
    /// Every contributing period from its maintained cells at its cursor,
    /// plus the exact tail after it: `(period, served_at, tail_entries)`.
    Maintained(Vec<(String, CommitSeq, usize)>),
    /// The literal journal fold, and why maintained cells could not answer.
    Literal(String),
}

impl Served {
    /// Entry payloads decoded for the tails; `None` for a literal fold.
    #[must_use]
    pub fn tail_length(&self) -> Option<usize> {
        match self {
            Self::Maintained(periods) => Some(periods.iter().map(|(_, _, tail)| tail).sum()),
            Self::Literal(_) => None,
        }
    }
}

/// [`trial_balance`] at the frontier, answered from maintained registers
/// when every period ending on or before the selection's last day can be
/// served exactly (plan §5.3, fa-715), and from the literal fold otherwise.
/// Both yield the same report; [`Served`] says which ran. Maintained monetary
/// sums come from checked cells and their exact tails. Metadata is enumerated
/// at the selected snapshot; any unservable period requires one shared
/// canonical-prefix scan to establish emptiness. [`Served::tail_length`]
/// counts tail decodes only, not those metadata and completeness checks.
pub fn trial_balance_served<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
) -> Result<(TrialBalance, Served), RegisterError> {
    trial_balance_served_at(db, book, periods, None)
}

/// A trial balance at `known_at`, using that snapshot's retained register
/// state and exact tail when available. Metadata, cached cells and journal
/// contributions all use the same coordinate. This is a retained-snapshot
/// optimization, not a claim that certified RegisterCheckpoints exist.
pub fn trial_balance_served_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<(TrialBalance, Served), RegisterError> {
    trial_balance_served_at_inner(db, None, book, periods, known_at, None)
}

/// A trial balance at one recorded prefix, using durable register checkpoints
/// and their exact tails when available. Loading checkpoint objects uses the
/// caller's query context. A missing or damaged cache falls back to the same
/// authoritative journal fold as [`trial_balance_served_at`].
pub fn trial_balance_served_at_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<(TrialBalance, Served), RegisterError> {
    trial_balance_served_at_inner(db, Some(cx), book, periods, known_at, None)
}

/// A resident trial balance with independently enumerated source metadata
/// carried between reads. The native prefix marker authenticates every reuse;
/// edits, migration changes and unavailable history keep the literal path.
/// Callers admit the whole selected book before accessing this memo, just as
/// for [`trial_balance_served_at_with_context`]. Monetary cells and tails are
/// still checked on every read; no amounts are taken from this memo.
pub fn trial_balance_served_at_carried<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    history: &mut ReportHistoryMemo,
) -> Result<(TrialBalance, Served), RegisterError> {
    report_checkpoint(Some(cx))?;
    trial_balance_served_at_inner(db, Some(cx), book, periods, known_at, Some(history))
}

fn trial_balance_served_at_inner<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    history: Option<&mut ReportHistoryMemo>,
) -> Result<(TrialBalance, Served), RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let selected = select_periods(db, book, periods, seq)?;
    let mut through = None;
    for p in &selected {
        let end = period_at(db, book, p, seq)?
            .end
            .0
            .checked_sub(1)
            .ok_or_else(|| KernelError::Corrupt("period end underflow".into()))?;
        through = Some(through.map_or(DateDay(end), |d: DateDay| d.max(DateDay(end))));
    }
    let maintained = match through {
        Some(day) => maintained_sums(db, cx, book, day, seq, history, false)?,
        None => Err("no period was selected".to_string()),
    };
    match maintained {
        Ok(stock) => Ok((
            trial_balance_from_sums(db, cx, stock.sums, selected, seq, through)?,
            Served::Maintained(stock.served),
        )),
        Err(reason) => Ok((
            report_at(db, cx, book, selected, seq, None, through, &[], None)?,
            Served::Literal(reason),
        )),
    }
}

/// Per-(account, unit) column sums: `[debits, credits, debits_pending,
/// credits_pending]`.
type ColumnSums = BTreeMap<(VId, u32), [i128; 4]>;

/// `(period, served_at, tail_entries)` of each period maintained cells answered.
type ServedPeriods = Vec<(String, CommitSeq, usize)>;

struct MaintainedStock {
    sums: ColumnSums,
    periods: BTreeSet<String>,
    served: ServedPeriods,
}

/// The trial balance's column sums through `day` from maintained cells, or
/// why they cannot answer exactly: a period straddles `day` (the literal
/// fold selects by date inside it), or a period with postings has no
/// servable cells.
fn maintained_sums<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    day: DateDay,
    seq: CommitSeq,
    history: Option<&mut ReportHistoryMemo>,
    check_civil_dates: bool,
) -> Result<Result<MaintainedStock, String>, RegisterError> {
    report_checkpoint(cx)?;
    let mut source = match history {
        Some(history) => Some(history.read(db, cx, book, seq)?),
        None => None,
    };
    let (accounts, mut periods) = match &source {
        Some(source) => source.metadata(),
        None => report_metadata_at(db, cx, book, seq)?,
    };
    if check_civil_dates && !period_dates_match_calendar(book, &periods) {
        return Ok(Err("period dates differ from the book calendar".into()));
    }
    periods.retain(|period| period.start <= day);
    for period in &periods {
        let last = DateDay(
            period
                .end
                .0
                .checked_sub(1)
                .ok_or_else(|| KernelError::Corrupt("period end underflow".into()))?,
        );
        if last > day {
            return Ok(Err(format!(
                "period `{}` straddles {}",
                period.code,
                day.render()
            )));
        }
    }
    let mut stock = MaintainedStock {
        sums: ColumnSums::new(),
        periods: BTreeSet::new(),
        served: Vec::new(),
    };
    let mut populated_periods = None;
    for period in periods {
        report_checkpoint(cx)?;
        stock.periods.insert(period.code.clone());
        let head = match maintained_fold_at(db, cx, book, &period.code, &accounts, seq) {
            Ok(head) => head,
            Err(RegisterError::Overflow | RegisterError::Capacity(_)) => {
                // A period-local tail cannot diagnose the complete report's
                // selected scope or its first overflowing source contribution.
                return Ok(Err(
                    "maintained tail requires a literal capacity diagnosis".into()
                ));
            }
            Err(error) => return Err(error),
        };
        let Some(head) = head else {
            let populated = match source.as_mut() {
                Some(source) => source.period_has_postings(db, cx, book, &period.code)?,
                None => {
                    period_has_postings_at(db, cx, book, &period.code, seq, &mut populated_periods)?
                }
            };
            if populated {
                return Ok(Err(unservable(&period.code)));
            }
            continue;
        };
        match add_cells(&mut stock.sums, &head.fold) {
            Ok(()) => {}
            Err(RegisterError::Overflow) => {
                // Only the literal selected prefix can identify the source
                // entry of an overflowing cross-period registered cell.
                return Ok(Err(
                    "combined maintained cells require a literal capacity diagnosis".into(),
                ));
            }
            Err(error) => return Err(error),
        }
        stock
            .served
            .push((period.code, head.served_at, head.tail_entries));
    }
    Ok(Ok(stock))
}

// The calendar resolves every entry's effective date when building register
// cells. A drifted period projection cannot establish which cells are wholly
// before a civil cutoff. Calendar definitions are generated once per year.
fn period_dates_match_calendar(book: &BookContext, periods: &[PeriodRow]) -> bool {
    periods
        .chunk_by(|a, b| a.fiscal_year == b.fiscal_year)
        .all(|year| {
            let Ok(definitions) = book.calendar.periods_for_year(year[0].fiscal_year) else {
                return false;
            };
            definitions.len() == year.len()
                && definitions.iter().all(|definition| {
                    year.iter().any(|period| {
                        definition.code == period.code
                            && period.vid
                                == fa_model::period_vid(&book.calendar.id, &definition.code)
                            && definition.start == period.start
                            && definition.end == period.end
                    })
                })
        })
}

fn maintained_fold_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    period: &str,
    accounts: &[AccountRow],
    known_at: CommitSeq,
) -> Result<Option<HeadFold>, RegisterError> {
    match cx {
        Some(cx) => maintainer::fold_at_with_context(db, cx, book, period, accounts, known_at),
        None => maintainer::fold_at(db, book, period, accounts, known_at),
    }
}

/// Why maintained cells could not answer for a period with postings, and
/// how to make them answer.
fn unservable(period: &str) -> String {
    format!(
        "period `{period}` has postings but its maintained cells cannot answer at the selected snapshot (no or damaged state, drifted cells, or a tail outside this process's delta window); the journal is folded literally; `fa registers advance --period {period}` or a daemon's register cycle maintains future read snapshots"
    )
}

/// Add a fold's posted and pending cells into trial-balance column sums.
fn add_cells(sums: &mut ColumnSums, fold: &Fold) -> Result<(), RegisterError> {
    for (cells, column) in [(&fold.cells, 0), (&fold.pending, 2)] {
        for cell in cells {
            let sum = sums
                .entry((cell.key.account, cell.key.unit_id))
                .or_insert([0; 4]);
            sum[column] = sum[column]
                .checked_add(cell.debits)
                .ok_or(RegisterError::Overflow)?;
            sum[column + 1] = sum[column + 1]
                .checked_add(cell.credits)
                .ok_or(RegisterError::Overflow)?;
        }
    }
    Ok(())
}

/// [`period_activity`] at the frontier: the selected periods' maintained
/// cells plus their exact tails when every selected period with postings
/// can be served that way, and the literal fold otherwise (fa-715). Both
/// yield the same report; [`Served`] says which ran.
pub fn period_activity_served<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
) -> Result<(TrialBalance, Served), RegisterError> {
    period_activity_served_at(db, book, periods, None)
}

/// Period activity at a fixed known-at snapshot, served from retained
/// maintained cells plus an exact bounded tail, or from the literal fold.
pub fn period_activity_served_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<(TrialBalance, Served), RegisterError> {
    period_activity_served_at_inner(db, None, book, periods, known_at, None)
}

/// Period activity at one recorded prefix, using durable register checkpoints
/// and exact tails through the caller's query context. Unavailable derived
/// state never changes the report: the authoritative literal fold is the
/// fallback, with the serving choice returned separately.
pub fn period_activity_served_at_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<(TrialBalance, Served), RegisterError> {
    period_activity_served_at_inner(db, Some(cx), book, periods, known_at, None)
}

/// Period activity with resident source metadata and empty-period evidence.
/// Reuse is authenticated against the exact native prefix and never changes
/// the maintained-cell checks, literal fallback or requested coordinate.
/// Admit the selected whole-book observation before accessing `history`.
pub fn period_activity_served_at_carried<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    history: &mut ReportHistoryMemo,
) -> Result<(TrialBalance, Served), RegisterError> {
    report_checkpoint(Some(cx))?;
    period_activity_served_at_inner(db, Some(cx), book, periods, known_at, Some(history))
}

fn period_activity_served_at_inner<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    history: Option<&mut ReportHistoryMemo>,
) -> Result<(TrialBalance, Served), RegisterError> {
    report_checkpoint(cx)?;
    let seq = resolve_known_at(db, known_at)?;
    let selected = select_periods(db, book, periods, seq)?;
    let mut source = match history {
        Some(history) => Some(history.read(db, cx, book, seq)?),
        None => None,
    };
    let (accounts, _) = match &source {
        Some(source) => source.metadata(),
        None => report_metadata_at(db, cx, book, seq)?,
    };
    let mut sums = ColumnSums::new();
    let mut served = Vec::new();
    let mut populated_periods = None;
    for code in &selected {
        report_checkpoint(cx)?;
        let head = match maintained_fold_at(db, cx, book, code, &accounts, seq) {
            Ok(head) => head,
            Err(RegisterError::Overflow | RegisterError::Capacity(_)) => {
                return Ok((
                    report_at(db, cx, book, selected.clone(), seq, None, None, &[], None)?,
                    Served::Literal("maintained tail requires a literal capacity diagnosis".into()),
                ));
            }
            Err(error) => return Err(error),
        };
        match head {
            Some(head) => {
                match add_cells(&mut sums, &head.fold) {
                    Ok(()) => {}
                    Err(RegisterError::Overflow) => {
                        // As in `maintained_sums`: only the literal fold can
                        // name the source entry of an overflowing
                        // cross-period cell.
                        return Ok((
                            report_at(db, cx, book, selected.clone(), seq, None, None, &[], None)?,
                            Served::Literal(
                                "combined maintained cells require a literal capacity diagnosis"
                                    .into(),
                            ),
                        ));
                    }
                    Err(error) => return Err(error),
                }
                served.push((code.clone(), head.served_at, head.tail_entries));
            }
            None => {
                let populated = match source.as_mut() {
                    Some(source) => source.period_has_postings(db, cx, book, code)?,
                    None => {
                        period_has_postings_at(db, cx, book, code, seq, &mut populated_periods)?
                    }
                };
                if populated {
                    let reason = unservable(code);
                    return Ok((
                        report_at(db, cx, book, selected.clone(), seq, None, None, &[], None)?,
                        Served::Literal(reason),
                    ));
                }
            }
        }
    }
    Ok((
        trial_balance_from_sums(db, cx, sums, selected, seq, None)?,
        Served::Maintained(served),
    ))
}

/// Read the selected snapshot's metadata rows, independently of derived
/// IN_BOOK edges. Missing membership edges cannot remove a historical period
/// or account from a maintained report. This currently scans vertex metadata;
/// it is not a claim of work independent of unrelated book history.
fn report_metadata_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    seq: CommitSeq,
) -> Result<(Vec<AccountRow>, Vec<PeriodRow>), RegisterError> {
    report_checkpoint(cx)?;
    let mut accounts = Vec::new();
    let mut periods = Vec::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        report_checkpoint(cx)?;
        if row.labels.contains(&label::ACCOUNT) {
            accounts.push(AccountRow::decode(&row)?);
        }
        if row.labels.contains(&label::PERIOD) {
            let period = PeriodRow::decode(&row)?;
            if period.calendar_id == book.calendar.id {
                periods.push(period);
            }
        }
    }
    accounts.sort_by(|a, b| a.code.cmp(&b.code));
    periods.sort_by(|a, b| {
        (a.fiscal_year, a.ordinal, &a.code).cmp(&(b.fiscal_year, b.ordinal, &b.code))
    });
    report_checkpoint(cx)?;
    Ok((accounts, periods))
}

/// Preserve the context-aware read's cancellation boundary during metadata
/// and canonical-prefix inspection. The legacy context-free API has no Cx.
fn report_checkpoint(cx: Option<&QueryCx>) -> Result<(), RegisterError> {
    if let Some(cx) = cx {
        cx.checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)
            .map_err(KernelError::from)?;
    }
    Ok(())
}

/// A missing cache is skippable only when the canonical selected Entry prefix
/// proves its period has no legs. IN_PERIOD edges are derived and cannot prove
/// absence. Build this population lazily once per report, sharing it across
/// every unservable period at the same book and known-at coordinate. Resolved
/// holds still count conservatively; their exact monetary effect belongs to
/// the literal fold. This can scan and decode the complete selected prefix.
fn period_has_postings_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    period: &str,
    seq: CommitSeq,
    populated: &mut Option<BTreeSet<String>>,
) -> Result<bool, RegisterError> {
    report_checkpoint(cx)?;
    if let Some(periods) = populated.as_ref() {
        return Ok(periods.contains(period));
    }
    let mut periods = BTreeSet::new();
    let mut resolver = PeriodOf::new(book);
    let mut runs = BTreeMap::new();
    // Reuse the literal reader's payload and migration-selection laws, but
    // retain only the period population, checking cancellation while decoding.
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        report_checkpoint(cx)?;
        let Some(entry) = entry_from_row(db, &row, book, seq)? else {
            continue;
        };
        if !fa_journal::migration::visible_at(db, &entry, seq, &mut runs)? {
            continue;
        }
        if !entry.proposal.legs.is_empty() {
            periods.insert(resolver.period(&entry)?.to_string());
        }
    }
    report_checkpoint(cx)?;
    let contains = periods.contains(period);
    *populated = Some(periods);
    Ok(contains)
}

/// A stock position on a civil day, independent of when postings were recorded
/// (`fa-a57x`, plan §7.5, §12.1). Includes adjustment/closing periods and every
/// account type (`stock`, `flow`, `memo`) folded inception-to-date (`EFFECTIVE <= day`);
/// `Memo` and `Statistical` accounts (`AccountType::is_memo()`) are excluded from
/// monetary `unit_totals` and `pending_unit_totals`. Stock versus flow is a
/// report/statement selector choice, not an implicit branch on an account's type.
pub fn balance_as_of<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    balance_as_of_filtered(db, None, book, day, known_at, None)
}

/// Literal civil-date stock fold with caller query-context cancellation
/// checkpoints (`fa-zc5w`).
pub fn balance_as_of_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    balance_as_of_filtered(db, Some(cx), book, day, known_at, None)
}

/// Two independent inception-to-date stock folds and their visible journal
/// entries, all at one recorded prefix. The opening stock is absent only when
/// the inclusive interval starts at the first representable civil day.
pub struct StockWindow {
    pub opening: Option<TrialBalance>,
    pub closing: TrialBalance,
    pub entries: Vec<(VId, Entry, CommitSeq)>,
}

/// Select and authenticate the native prefix once for a movement report.
/// Its stock folds retain the same pending-release, migration and overflow
/// laws as [`balance_as_of`]. Callers independently reconcile their movements.
pub fn stock_window<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    from: DateDay,
    through: DateDay,
    at: CommitSeq,
) -> Result<StockWindow, RegisterError> {
    if from > through {
        return Err(RegisterError::InvalidSelection(
            "stock window starts after its closing day".into(),
        ));
    }
    report_checkpoint(Some(cx))?;
    let seq = resolve_known_at(db, Some(at))?;
    let mut periods = Vec::new();
    let mut entries = Vec::new();
    let mut runs = BTreeMap::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        report_checkpoint(Some(cx))?;
        if row.labels.contains(&label::PERIOD) {
            let period = PeriodRow::decode(&row)?;
            if period.calendar_id == book.calendar.id && period.start <= through {
                periods.push((period.start, period.code));
            }
        }
        let Some(entry) = entry_from_row(db, &row, book, seq)? else {
            continue;
        };
        if row.created_at.0 == 0 || row.created_at > seq {
            return Err(KernelError::Corrupt(
                "stock window entry has an invalid recorded sequence".into(),
            )
            .into());
        }
        if fa_journal::migration::visible_at(db, &entry, seq, &mut runs)? {
            entries.push((row.vid, entry, row.created_at));
        }
    }
    entries.sort_by_key(|(vid, _, recorded)| (*recorded, vid.0));
    let fold = |day| {
        report_checkpoint(Some(cx))?;
        let selected: BTreeSet<_> = periods
            .iter()
            .filter(|(start, _)| *start <= day)
            .map(|(_, code)| code.clone())
            .collect();
        report_from_entries(
            db,
            Some(cx),
            book,
            selected.into_iter().collect(),
            seq,
            None,
            Some(day),
            &[],
            None,
            &entries,
        )
    };
    let opening = from
        .0
        .checked_sub(1)
        .map(|day| fold(DateDay(day)))
        .transpose()?;
    let closing = fold(through)?;
    Ok(StockWindow {
        opening,
        closing,
        entries,
    })
}

/// Read a civil-date stock position from complete maintained periods at one
/// recorded frontier. A cutoff inside any selected period or an unusable
/// register falls back to the literal date predicate. Admit the whole book
/// at the selected frontier before inspecting its register window.
pub fn balance_as_of_served<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
    history: Option<&mut ReportHistoryMemo>,
) -> Result<(TrialBalance, Served), RegisterError> {
    report_checkpoint(Some(cx))?;
    let seq = resolve_known_at(db, known_at)?;
    match maintained_sums(db, Some(cx), book, day, seq, history, true)? {
        Ok(stock) => Ok((
            trial_balance_from_sums(
                db,
                Some(cx),
                stock.sums,
                stock.periods.into_iter().collect(),
                seq,
                Some(day),
            )?,
            Served::Maintained(stock.served),
        )),
        Err(reason) => Ok((
            balance_as_of_with_context(db, cx, book, day, Some(seq))?,
            Served::Literal(reason),
        )),
    }
}

fn balance_as_of_filtered<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
    filter: Option<&DimensionFilter>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(cx)?;
    let seq = resolve_known_at(db, known_at)?;
    let mut periods = BTreeSet::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        report_checkpoint(cx)?;
        if row.labels.contains(&label::PERIOD) {
            let p = PeriodRow::decode(&row)?;
            if p.calendar_id == book.calendar.id && p.start <= day {
                periods.insert(p.code);
            }
        }
    }
    report_at(
        db,
        cx,
        book,
        periods.into_iter().collect(),
        seq,
        None,
        Some(day),
        &[],
        filter,
    )
}

/// Movement within the explicitly selected periods. Overlapping civil dates
/// remain distinct by period identity, and repeated codes contribute only once.
pub fn period_activity<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    period_activity_excluding_classes(db, book, periods, known_at, &[])
}

/// Literal period activity fold with caller query-context cancellation
/// checkpoints (`fa-zc5w`).
pub fn period_activity_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(Some(cx))?;
    let seq = resolve_known_at(db, known_at)?;
    let mut activity = report_at(
        db,
        Some(cx),
        book,
        select_periods(db, book, periods, seq)?,
        seq,
        None,
        None,
        &[],
        None,
    )?;
    activity.activity = true;
    Ok(activity)
}

/// Activity strictly within the half-open civil-date range `[start, end_exclusive)`
/// with caller query-context cancellation checkpoints (`fa-zc5w`, plan §4.8).
pub fn activity_range_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    start: DateDay,
    end_exclusive: DateDay,
    known_at: Option<CommitSeq>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(Some(cx))?;
    if start >= end_exclusive {
        return Err(RegisterError::InvalidSelection(format!(
            "effective date range [{}..{}) must have start < end",
            start.render(),
            end_exclusive.render(),
        )));
    }
    let last_included = end_exclusive
        .pred()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let seq = resolve_known_at(db, known_at)?;
    let mut periods = BTreeSet::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        report_checkpoint(Some(cx))?;
        if row.labels.contains(&label::PERIOD) {
            let period = PeriodRow::decode(&row)?;
            if period.calendar_id == book.calendar.id
                && period.start < end_exclusive
                && period.end > start
            {
                periods.insert(period.code);
            }
        }
    }
    let mut activity = report_at(
        db,
        Some(cx),
        book,
        periods.into_iter().collect(),
        seq,
        Some(start),
        Some(last_included),
        &[],
        None,
    )?;
    activity.activity = true;
    Ok(activity)
}

/// Movement within the selected periods, excluding the named accounting
/// classes and exact reversals of those classes. This is the same authoritative
/// payload fold as [`period_activity`]; retained register cells never contribute.
/// In particular, income statements exclude Closing transfers without excluding
/// operating adjustments merely because they share a Closing-kind period.
///
/// Reversal lineage is checked against the retained target digest and followed
/// to its original class, including a reversal of a reversal. If Closing is
/// excluded, a Migration whose original entry lies in a Closing-kind period is
/// refused: its current payload does not retain the source's accounting class,
/// so treating it as either ordinary income or a closing transfer would guess.
pub fn period_activity_excluding_classes<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
) -> Result<TrialBalance, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    report_at(
        db,
        None,
        book,
        select_periods(db, book, periods, seq)?,
        seq,
        None,
        None,
        excluded_classes,
        None,
    )
}

/// Cumulative activity through a civil date, using the same accounting-class
/// and verified reversal-lineage policy as period activity. Unlike stock,
/// this can exclude Closing transfers without erasing the income they close.
/// The caller must admit the complete as-of scope before calling this fold.
pub fn activity_as_of_excluding_classes<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
    excluded_classes: &[EntryClass],
) -> Result<TrialBalance, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let mut periods = BTreeSet::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        if row.labels.contains(&label::PERIOD) {
            let period = PeriodRow::decode(&row)?;
            if period.calendar_id == book.calendar.id && period.start <= day {
                periods.insert(period.code);
            }
        }
    }
    let mut activity = report_at(
        db,
        None,
        book,
        periods.into_iter().collect(),
        seq,
        None,
        Some(day),
        excluded_classes,
        None,
    )?;
    activity.activity = true;
    Ok(activity)
}

/// The legs a dimension-filtered report folds (plan §4.1, bead fa-ficc):
/// those tagging `dimension` with one of `values`, typically a value and
/// its descendants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DimensionFilter {
    pub dimension: u32,
    pub values: BTreeSet<VId>,
}

impl DimensionFilter {
    fn admits(&self, leg: &fa_model::LegPayload) -> bool {
        leg.dimension_set
            .iter()
            .any(|(dimension, value)| *dimension == self.dimension && self.values.contains(value))
    }
}

/// [`trial_balance_at`] over only the legs `filter` admits. Always the
/// literal journal fold: maintained cells carry no dimension. The other legs
/// of a tagged entry are left out, so the report need not balance.
pub fn trial_balance_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<TrialBalance, RegisterError> {
    trial_balance_filtered(db, book, periods, known_at, Some(filter))
}

/// [`period_activity`] over only the legs `filter` admits.
pub fn period_activity_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<TrialBalance, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    report_at(
        db,
        None,
        book,
        select_periods(db, book, periods, seq)?,
        seq,
        None,
        None,
        &[],
        Some(filter),
    )
}

/// [`balance_as_of`] over only the legs `filter` admits.
pub fn balance_as_of_tagged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    day: DateDay,
    known_at: Option<CommitSeq>,
    filter: &DimensionFilter,
) -> Result<TrialBalance, RegisterError> {
    balance_as_of_filtered(db, None, book, day, known_at, Some(filter))
}

pub(crate) fn select_periods<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[String],
    seq: CommitSeq,
) -> Result<Vec<String>, RegisterError> {
    if periods.is_empty() {
        return Err(RegisterError::InvalidSelection(
            "select at least one period or an as-of date".into(),
        ));
    }
    let unique: BTreeSet<_> = periods.iter().cloned().collect();
    for code in &unique {
        period_at(db, book, code, seq)?;
    }
    Ok(unique.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
fn report_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: Vec<String>,
    seq: CommitSeq,
    effective_start: Option<DateDay>,
    through: Option<DateDay>,
    excluded_classes: &[EntryClass],
    filter: Option<&DimensionFilter>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(cx)?;
    let entries =
        entries_at_counted_with_context(db, cx, book, seq, &mut EntryReadCount::default())?;
    report_from_entries(
        db,
        cx,
        book,
        periods,
        seq,
        effective_start,
        through,
        excluded_classes,
        filter,
        &entries,
    )
}

#[allow(clippy::too_many_arguments)]
fn report_from_entries<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    book: &BookContext,
    periods: Vec<String>,
    seq: CommitSeq,
    effective_start: Option<DateDay>,
    through: Option<DateDay>,
    excluded_classes: &[EntryClass],
    filter: Option<&DimensionFilter>,
    entries: &[(VId, Entry, CommitSeq)],
) -> Result<TrialBalance, RegisterError> {
    let mut sums: BTreeMap<(VId, u32), [i128; 4]> = BTreeMap::new();
    let resolved = resolutions(entries)?;
    let by_id: BTreeMap<_, _> = if excluded_classes.is_empty() {
        BTreeMap::new()
    } else {
        entries
            .iter()
            .map(|(vid, entry, at)| (*vid, (entry, *at)))
            .collect()
    };
    for (vid, entry, recorded_at) in entries {
        report_checkpoint(cx)?;
        if entry.proposal.legs.is_empty() {
            continue;
        }
        let pending = entry.proposal.class == EntryClass::PENDING;
        // Releases are evaluated at the known-at frontier. They release the
        // original period, irrespective of their own posting effective date.
        if pending && resolved.contains_key(vid) {
            continue;
        }
        let selected = match (effective_start, through) {
            (Some(start), Some(day)) => {
                entry.proposal.effective_date >= start && entry.proposal.effective_date <= day
            }
            (None, Some(day)) => entry.proposal.effective_date <= day,
            _ => periods.binary_search(&entry_period(book, entry)?).is_ok(),
        };
        if !selected {
            continue;
        }
        if !accounting_class_included(db, book, seq, (*vid, entry), &by_id, excluded_classes)? {
            continue;
        }
        for leg in &entry.proposal.legs {
            if filter.is_some_and(|filter| !filter.admits(leg)) {
                continue;
            }
            let e = sums
                .entry((leg.account_ref, leg.amount.unit.0))
                .or_insert([0; 4]);
            let column = match (pending, leg.side) {
                (false, Side::Debit) => 0,
                (false, Side::Credit) => 1,
                (true, Side::Debit) => 2,
                (true, Side::Credit) => 3,
            };
            let amount = &mut e[column];
            capacity_add(amount, leg.amount.mantissa, |accumulated| {
                RegisterCapacity {
                    account: leg.account_ref,
                    unit_id: leg.amount.unit.0,
                    functional: false,
                    pending,
                    side: leg.side,
                    periods: if through.is_some() {
                        Vec::new()
                    } else {
                        periods.clone()
                    },
                    effective_through: through,
                    by_entity: false,
                    entity: None,
                    source: entry.entry_ref(*vid),
                    recorded_at: *recorded_at,
                    known_at: seq,
                    accumulated,
                    incoming: leg.amount.mantissa,
                }
            })?;
        }
    }
    trial_balance_from_sums(db, cx, sums, periods, seq, through)
}

/// A trial balance over per-(account, unit) column sums `[debits, credits,
/// debits_pending, credits_pending]` known at `seq`. The literal fold and
/// the maintained read share it, so both reports follow one law.
fn trial_balance_from_sums<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: Option<&QueryCx>,
    sums: ColumnSums,
    periods: Vec<String>,
    seq: CommitSeq,
    through: Option<DateDay>,
) -> Result<TrialBalance, RegisterError> {
    report_checkpoint(cx)?;
    let mut rows = Vec::with_capacity(sums.len());
    let mut unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut pending_unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    for ((account, unit_id), [debits, credits, debits_pending, credits_pending]) in sums {
        report_checkpoint(cx)?;
        let row = db.vertex_at(account, seq)?.ok_or_else(|| {
            KernelError::Corrupt(format!("missing account {account:?} at sequence {}", seq.0))
        })?;
        let a = AccountRow::decode(&row)?;
        let (code, name, account_type) = (a.code, a.name, AccountType(a.account_type));
        if !account_type.is_memo() {
            let t = unit_totals.entry(unit_id).or_insert((0, 0));
            t.0 = t.0.checked_add(debits).ok_or(RegisterError::Overflow)?;
            t.1 = t.1.checked_add(credits).ok_or(RegisterError::Overflow)?;
            let p = pending_unit_totals.entry(unit_id).or_insert((0, 0));
            p.0 =
                p.0.checked_add(debits_pending)
                    .ok_or(RegisterError::Overflow)?;
            p.1 =
                p.1.checked_add(credits_pending)
                    .ok_or(RegisterError::Overflow)?;
        }
        rows.push(TbRow {
            account,
            code,
            name,
            account_type,
            unit_id,
            debits,
            credits,
            debits_pending,
            credits_pending,
        });
    }
    rows.sort_by(|a, b| a.code.cmp(&b.code).then(a.unit_id.cmp(&b.unit_id)));
    Ok(TrialBalance {
        periods,
        known_at: seq,
        effective_through: through,
        activity: through.is_none(),
        rows,
        unit_totals,
        pending_unit_totals,
    })
}

/// Native and functional activity apply the same accounting-class policy.
/// In particular, a Closing period can also contain operating adjustments;
/// only the retained entry class and its verified reversal lineage decide.
pub(crate) fn accounting_class_included<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    source: (VId, &Entry),
    entries: &BTreeMap<VId, (&Entry, CommitSeq)>,
    excluded_classes: &[EntryClass],
) -> Result<bool, RegisterError> {
    if excluded_classes.is_empty() {
        return Ok(true);
    }
    let (vid, entry) = source;
    let (original_vid, original) = accounting_origin(vid, entry, entries)?;
    if excluded_classes.contains(&entry.proposal.class)
        || excluded_classes.contains(&original.proposal.class)
    {
        return Ok(false);
    }
    if excluded_classes.contains(&EntryClass::CLOSING)
        && original.proposal.class == EntryClass::MIGRATION
    {
        let code = entry_period(book, original)?;
        if period_at(db, book, &code, at)?.kind == PeriodKind::Closing {
            return Err(RegisterError::InvalidSelection(format!(
                "cannot classify migration entry {:032x} in Closing period `{code}` for activity excluding Closing: its original accounting class is not retained",
                original_vid.0
            )));
        }
    }
    Ok(true)
}

/// Exact reversals carry the economic class of the original entry for a
/// class-filtered report. The lookup is over one already-admitted journal
/// prefix, so lineage cannot consult a later head or a mutable projection.
fn accounting_origin<'a>(
    vid: VId,
    entry: &'a Entry,
    entries: &BTreeMap<VId, (&'a Entry, CommitSeq)>,
) -> Result<(VId, &'a Entry), RegisterError> {
    let mut current_vid = vid;
    let mut current = entry;
    let mut visited = BTreeSet::new();
    while current.proposal.class == EntryClass::REVERSAL {
        if !visited.insert(current_vid) {
            return Err(KernelError::Corrupt(format!(
                "reversal lineage of {:032x} cycles at {:032x}",
                vid.0, current_vid.0
            ))
            .into());
        }
        let target = match current.proposal.supersession.as_slice() {
            [supersession] if supersession.kind == fa_model::SupersessionKind::Reverses => {
                supersession.target
            }
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "reversal entry {:032x} does not name exactly one Reverses target",
                    current_vid.0
                ))
                .into());
            }
        };
        let Some((original, original_at)) = entries.get(&target.vid) else {
            return Err(KernelError::Corrupt(format!(
                "reversal entry {:032x} names target {:032x} absent from its visible journal prefix",
                current_vid.0, target.vid.0
            )).into());
        };
        let current_at = entries
            .get(&current_vid)
            .map(|(_, at)| *at)
            .ok_or_else(|| KernelError::Corrupt("reversal absent from its journal index".into()))?;
        if original.entry_digest != target.entry_digest || *original_at > current_at {
            return Err(KernelError::Corrupt(format!(
                "reversal entry {:032x} has a mismatched or later target {:032x}",
                current_vid.0, target.vid.0
            ))
            .into());
        }
        current_vid = target.vid;
        current = original;
    }
    Ok((current_vid, current))
}

/// Candidate periods for a stock position. The actual fold must additionally
/// test each posting's effective date against `day`; period selection alone
/// cannot implement an intra-period cutoff. Special periods contribute too.
#[must_use]
pub fn periods_for_balance(
    day: fa_time::DateDay,
    all_periods: &[fa_time::PeriodDef],
) -> Vec<String> {
    all_periods
        .iter()
        .filter(|p| p.start <= day)
        .map(|p| p.code.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_time::{DateDay, PeriodDef, PeriodKind};

    fn selection_row(
        vid: usize,
        mut labels: Vec<fgdb_delta_types::LabelId>,
        period: Option<CanonicalScalar>,
    ) -> VertexRow {
        labels.sort_unstable();
        VertexRow {
            vid: VId(vid as u128),
            birth_ordinal: 0,
            created_at: CommitSeq(1),
            retired_at: None,
            labels,
            props: period
                .map(|value| (property::EFFECTIVE_PERIOD, value))
                .into_iter()
                .collect(),
        }
    }

    fn literal_register_candidates<'a>(
        rows: &'a [VertexRow],
        period: &str,
        expected: &BTreeSet<VId>,
        linked: &BTreeSet<VId>,
    ) -> BTreeMap<VId, &'a VertexRow> {
        rows.iter()
            .filter(|row| {
                expected.contains(&row.vid)
                    || (row.labels.contains(&label::REGISTER)
                        && (linked.contains(&row.vid)
                            || matches!(prop(row, property::EFFECTIVE_PERIOD),
                                Some(CanonicalScalar::Text(p)) if p.as_str() == period)))
            })
            .map(|row| (row.vid, row))
            .collect()
    }

    #[test]
    fn indexed_register_candidates_preserve_every_corrupt_selection_route() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RegisterRows>();
        let mut rows = Vec::new();
        let mut expected = BTreeSet::from([VId(u128::MAX)]);
        let mut linked = BTreeSet::from([VId(u128::MAX)]);
        for labels in [
            vec![],
            vec![label::REGISTER],
            vec![label::ACCOUNT],
            vec![label::ACCOUNT, label::REGISTER],
        ] {
            for period in [
                None,
                Some(CanonicalScalar::ucs_basic_text("P").unwrap()),
                Some(CanonicalScalar::ucs_basic_text("Q").unwrap()),
                Some(CanonicalScalar::Int(7)),
            ] {
                for is_expected in [false, true] {
                    for is_linked in [false, true] {
                        let row = selection_row(rows.len(), labels.clone(), period.clone());
                        if is_expected {
                            expected.insert(row.vid);
                        }
                        if is_linked {
                            linked.insert(row.vid);
                        }
                        rows.push(row);
                    }
                }
            }
        }
        let index = RegisterRows::from_vertices(rows);
        for period in ["P", "Q", "absent"] {
            assert_eq!(
                index.stored(period, &expected, &linked),
                literal_register_candidates(&index.rows, period, &expected, &linked),
                "period={period}"
            );
        }
    }

    #[test]
    fn indexed_register_selection_does_not_rescan_large_books_for_each_period() {
        for unrelated in [1_000, 100_000] {
            let mut rows: Vec<_> = (0..unrelated)
                .map(|vid| selection_row(vid, vec![label::ENTRY], None))
                .collect();
            let mut periods = Vec::new();
            for number in 0..32 {
                let period = format!("P{number}");
                let start = rows.len();
                let named = Some(CanonicalScalar::ucs_basic_text(&period).unwrap());
                // Expected but mislabeled; linked but unnamed; named but
                // unlinked; non-register naming/linking that must be ignored.
                rows.push(selection_row(start, vec![label::ACCOUNT], None));
                rows.push(selection_row(start + 1, vec![label::REGISTER], None));
                rows.push(selection_row(
                    start + 2,
                    vec![label::REGISTER],
                    named.clone(),
                ));
                rows.push(selection_row(start + 3, vec![label::ACCOUNT], named));
                periods.push((
                    period,
                    BTreeSet::from([VId(start as u128), VId(u128::MAX)]),
                    BTreeSet::from([VId((start + 1) as u128), VId((start + 3) as u128)]),
                ));
            }
            let index = RegisterRows::from_vertices(rows);
            for (period, expected, linked) in &periods {
                let actual = index.stored(period, expected, linked);
                assert_eq!(actual.len(), 3);
                assert_eq!(
                    actual,
                    literal_register_candidates(&index.rows, period, expected, linked)
                );
            }
            let comparisons = usize::try_from(index.rows.len().ilog2()).unwrap() + 2;
            let bound = periods.len() * (4 * comparisons + 1);
            let work = index.candidate_rows_examined.load(Ordering::Relaxed);
            assert!(work <= bound, "unrelated={unrelated}: {work} > {bound}");
            eprintln!(
                "register selection vertices={} periods={} indexed_row_visits={work} literal_row_visits={}",
                index.rows.len(),
                periods.len(),
                index.rows.len() * periods.len()
            );
        }
    }

    #[test]
    fn cell_net_is_exact_at_the_i128_boundaries_and_none_on_overflow() {
        let cell = |debits, credits| Cell {
            key: CellKey {
                account: VId(1),
                unit_id: 1,
                period: "P".into(),
            },
            debits,
            credits,
            entry_count: 0,
        };
        for (debits, credits, expected) in [
            (0, 0, 0),
            (i128::MAX, 0, i128::MAX),
            (0, i128::MAX, -i128::MAX),
            (i128::MAX, i128::MAX, 0),
            (i128::MAX, i128::MAX - 1, 1),
            (i128::MAX - 1, i128::MAX, -1),
            (i128::MIN, 0, i128::MIN),
            (-1, i128::MAX, i128::MIN),
        ] {
            let value = cell(debits, credits);
            let original = value.clone();
            assert_eq!(value.net(), Some(expected));
            assert_eq!(value, original);
        }
        // These malformed public cells cannot come from a valid fold.
        // Their subtraction must still fail consistently in every profile.
        for (debits, credits) in [(i128::MAX, -1), (i128::MIN, 1), (0, i128::MIN)] {
            let value = cell(debits, credits);
            let original = value.clone();
            assert_eq!(value.net(), None);
            assert_eq!(value, original);
        }
    }

    fn period(code: &str, fy: i32, start: i32, end: i32) -> PeriodDef {
        PeriodDef {
            code: code.into(),
            fiscal_year: fy,
            ordinal: 1,
            kind: PeriodKind::Normal,
            start: DateDay(start),
            end: DateDay(end),
        }
    }

    #[test]
    fn stock_candidates_include_prior_years_and_special_periods() {
        let mut periods = vec![
            period("FY2025-P12", 2025, 100, 131),
            period("FY2026-P01", 2026, 131, 162),
            period("FY2026-P02", 2026, 162, 190),
            period("FY2026-P03", 2026, 190, 221),
        ];
        let mut adjustment = period("FY2025-ADJ", 2025, 130, 131);
        adjustment.kind = PeriodKind::Adjustment;
        periods.push(adjustment);
        let day = DateDay(170);
        assert_eq!(
            periods_for_balance(day, &periods),
            vec!["FY2025-P12", "FY2026-P01", "FY2026-P02", "FY2025-ADJ"]
        );
    }

    #[test]
    fn fold_digest_is_a_function_of_cells_and_watermark() {
        let key = CellKey {
            account: VId(1),
            unit_id: 1,
            period: "P".into(),
        };
        let a = vec![Cell {
            key: key.clone(),
            debits: 150,
            credits: 150,
            entry_count: 2,
        }];
        let mut b = a.clone();
        b[0].debits = 151;
        let holds = BTreeMap::new();
        // History 1: 100 at seq 5, then 50 at seq 7.
        let h1 = fold_leg_contribution(
            fold_leg_contribution(
                [0u8; 32],
                (CommitSeq(5), VId(10), 0),
                VId(1),
                1,
                Side::Debit,
                100,
            ),
            (CommitSeq(7), VId(11), 0),
            VId(1),
            1,
            Side::Debit,
            50,
        );
        // History 2: 50 at seq 5, then 100 at seq 7 (equal cell sum = 150, same watermark = 7).
        let h2 = fold_leg_contribution(
            fold_leg_contribution(
                [0u8; 32],
                (CommitSeq(5), VId(10), 0),
                VId(1),
                1,
                Side::Debit,
                50,
            ),
            (CommitSeq(7), VId(11), 0),
            VId(1),
            1,
            Side::Debit,
            100,
        );
        // History 3: different ordinal order within an entry.
        let h3 = fold_leg_contribution(
            fold_leg_contribution(
                [0u8; 32],
                (CommitSeq(5), VId(10), 1),
                VId(1),
                1,
                Side::Debit,
                100,
            ),
            (CommitSeq(7), VId(11), 0),
            VId(1),
            1,
            Side::Debit,
            50,
        );
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap(),
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap()
        );
        assert_ne!(
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap(),
            digest_of("P", &a, &[], Some(CommitSeq(7)), h2, &holds).unwrap(),
            "two histories with equal cell sums and identical watermark must have distinct fold digests"
        );
        assert_ne!(
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap(),
            digest_of("P", &a, &[], Some(CommitSeq(7)), h3, &holds).unwrap(),
            "leg ordinal within an entry is bound by fold_digest"
        );
        assert_ne!(
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap(),
            digest_of("P", &b, &[], Some(CommitSeq(7)), h1, &holds).unwrap()
        );
        assert_ne!(
            digest_of("P", &a, &[], Some(CommitSeq(7)), h1, &holds).unwrap(),
            digest_of("P", &a, &[], Some(CommitSeq(8)), h1, &holds).unwrap()
        );
        assert_ne!(
            register_vid(Id128([1; 16]), &key),
            register_vid(Id128([2; 16]), &key)
        );
    }

    #[test]
    fn cell_net_uses_checked_subtraction_and_detects_overflow() {
        let key = CellKey {
            account: VId(1),
            unit_id: 1,
            period: "P".into(),
        };
        let normal = Cell {
            key: key.clone(),
            debits: 250,
            credits: 100,
            entry_count: 2,
        };
        assert_eq!(normal.net(), Some(150));

        let credit_heavy = Cell {
            key: key.clone(),
            debits: 100,
            credits: 250,
            entry_count: 2,
        };
        assert_eq!(credit_heavy.net(), Some(-150));

        let overflow = Cell {
            key,
            debits: i128::MAX,
            credits: -1,
            entry_count: 2,
        };
        assert_eq!(overflow.net(), None);
    }

    #[test]
    fn unit_version_consolidation_preserves_single_version_and_folds_spanning_versions_exact() {
        let mut units = fa_money::UnitRegistry::with_defaults();
        let usd_v0 = units.lookup("USD@v0").unwrap();
        let usd_v1 = units
            .register(fa_money::Unit {
                code: "USD".into(),
                scale: 4,
                version: 1,
                kind: fa_money::UnitKind::Currency { iso4217: 840 },
                rounding_default: fa_money::RoundingLaw::HalfEven,
            })
            .unwrap();
        let mut cutovers = BTreeMap::new();
        cutovers.insert(
            usd_v0,
            fa_journal::UnitVersionCutoverRecord {
                previous_unit_id: usd_v0,
                previous_code: "USD".into(),
                previous_version: 0,
                previous_scale: 2,
                successor_unit_id: usd_v1,
                successor_version: 1,
                successor_scale: 4,
                effective_from: DateDay(20544),
                law: fa_model::ScaleConversionLaw::ExactPowerOfTen,
                control_entry: VId(77),
                recorded_at: CommitSeq(9),
            },
        );
        let mut predecessor_of = BTreeMap::new();
        predecessor_of.insert(usd_v1, usd_v0);
        let evo = fa_journal::UnitEvolutionState {
            units,
            cutovers,
            predecessor_of,
            added_by: BTreeMap::new(),
        };

        // 1. Historical single-version TB (only USD@v0) is untouched bit-for-bit.
        let mut march_tb = TrialBalance {
            periods: vec!["FY2026-P03".into()],
            known_at: CommitSeq(10),
            effective_through: Some(DateDay(20543)),
            activity: false,
            rows: vec![
                TbRow {
                    account: VId(1),
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET,
                    unit_id: usd_v0.0,
                    debits: 10_000, // 100.00 USD@v0
                    credits: 0,
                    debits_pending: 0,
                    credits_pending: 0,
                },
                TbRow {
                    account: VId(2),
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE,
                    unit_id: usd_v0.0,
                    debits: 0,
                    credits: 10_000,
                    debits_pending: 0,
                    credits_pending: 0,
                },
            ],
            unit_totals: BTreeMap::from([(usd_v0.0, (10_000, 10_000))]),
            pending_unit_totals: BTreeMap::new(),
        };
        let march_before = march_tb.canonical_bytes().unwrap();
        let conv_march = consolidate_trial_balance_unit_versions(&mut march_tb, &evo).unwrap();
        assert!(conv_march.is_empty());
        assert_eq!(march_tb.canonical_bytes().unwrap(), march_before);

        // 2. Spanning stock TB (100.00 USD@v0 + 50.1234 USD@v1) folds exact to 150.1234 USD@v1.
        let mut april_tb = TrialBalance {
            periods: vec!["FY2026-P04".into()],
            known_at: CommitSeq(12),
            effective_through: Some(DateDay(20573)),
            activity: false,
            rows: vec![
                TbRow {
                    account: VId(1),
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET,
                    unit_id: usd_v0.0,
                    debits: 10_000, // 100.00 USD@v0
                    credits: 0,
                    debits_pending: 0,
                    credits_pending: 0,
                },
                TbRow {
                    account: VId(1),
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET,
                    unit_id: usd_v1.0,
                    debits: 501_234, // 50.1234 USD@v1
                    credits: 0,
                    debits_pending: 0,
                    credits_pending: 0,
                },
                TbRow {
                    account: VId(2),
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE,
                    unit_id: usd_v0.0,
                    debits: 0,
                    credits: 10_000,
                    debits_pending: 0,
                    credits_pending: 0,
                },
                TbRow {
                    account: VId(2),
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE,
                    unit_id: usd_v1.0,
                    debits: 0,
                    credits: 501_234,
                    debits_pending: 0,
                    credits_pending: 0,
                },
            ],
            unit_totals: BTreeMap::from([
                (usd_v0.0, (10_000, 10_000)),
                (usd_v1.0, (501_234, 501_234)),
            ]),
            pending_unit_totals: BTreeMap::new(),
        };
        let conv_april = consolidate_trial_balance_unit_versions(&mut april_tb, &evo).unwrap();
        assert_eq!(conv_april.len(), 1);
        assert_eq!(conv_april[0].from_unit, usd_v0);
        assert_eq!(conv_april[0].to_unit, usd_v1);
        assert_eq!(conv_april[0].factor, 100);
        assert_eq!(conv_april[0].law, "ExactPowerOfTen");
        assert!(april_tb.is_balanced());
        assert_eq!(april_tb.rows.len(), 2);
        assert_eq!(april_tb.rows[0].unit_id, usd_v1.0);
        assert_eq!(april_tb.rows[0].debits, 1_501_234);
        assert_eq!(april_tb.rows[1].credits, 1_501_234);
        assert_eq!(
            april_tb.unit_totals.get(&usd_v1.0),
            Some(&(1_501_234, 1_501_234))
        );
        assert!(!april_tb.unit_totals.contains_key(&usd_v0.0));
    }
}
