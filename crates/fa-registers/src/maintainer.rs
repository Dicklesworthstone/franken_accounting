//! Native posted/pending period registers over the committed delta stream.
//!
//! Cells and the consumed frontier are one atomic publication. A prepared
//! advance owns no transaction and can be dropped; publication rejects a
//! changed basis. Only new Entry payloads are decoded during advancement,
//! plus the original Pending payload for each release. Leg mirrors are not
//! inputs. Complete immutable checkpoints can restore missing maintenance
//! state; a genuinely retired suffix still requires the authoritative fold.
//! Small maintenance headers retain FARSv2. Large pending-hold continuation
//! state uses a bounded FARSv3 pointer to a complete checkpoint staged in the
//! same publication, with the checkpoint's existing byte and count bounds.
//!
//! RegisterState and RegisterCheckpoint are disposable caches, not independent
//! balance proofs. This module does not maintain entity, open-item or availability
//! projections. Native reports use retained cells or complete checkpoints and
//! their exact tails, with the independent literal fold as the fallback.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_journal::rows::{AccountRow, bytes, prop, scalar_bytes, scalar_text};
use fa_model::symbols::{label, property, relation};
use fa_model::{ControlPayload, Entry, EntryClass, Id128, Reader, Writer};
use fa_money::Side;
use fgdb::{Database, WriteMismatchPolicy};
use fgdb_crypto::Hasher;
use fgdb_delta_types::{DeltaRow, ElementId, IndexError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

use crate::checkpoint::{self, CheckpointRef};
use crate::{Cell, CellKey, Fold, RegisterError};

/// What one publication consumed. `through` is the input frontier, not the
/// register write's own sequence or the last monetary contribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advance {
    pub period: String,
    pub from: CommitSeq,
    pub through: CommitSeq,
    pub published_at: CommitSeq,
    pub entries_decoded: usize,
    /// Legs this pass added to cells, posted and held: a full rebuild's
    /// whole fold, an incremental pass's tail. The work witness a §17
    /// rebuild bench reports (fa-ykbp); never persisted.
    pub legs_folded: u64,
    pub rebuilt: bool,
    pub wrote: bool,
    /// A complete checkpoint published atomically with these cells, when due.
    pub checkpoint: Option<CheckpointRef>,
    /// Effective commit cadence after applying registered retention floors.
    pub checkpoint_cadence: u64,
    /// A durable snapshot restored when the disposable maintenance state was absent.
    pub recovered_from: Option<CommitSeq>,
    pub fold: Fold,
    pub decision_card: fa_policy::DecisionCard,
    pub decision_card_digest: [u8; 32],
}

/// A computed advance with a private basis and immutable result. Computing
/// one changes no cells. Publication after *any* intervening commit refuses.
#[derive(Debug)]
pub struct PreparedAdvance {
    book_id: Id128,
    basis: CommitSeq,
    basis_root: fgdb_types::ObjectId,
    state: VId,
    expected_state: Option<CanonicalScalar>,
    reset_checkpoint: bool,
    incremental: bool,
    result: Advance,
}

impl PreparedAdvance {
    #[must_use]
    pub fn result(&self) -> &Advance {
        &self.result
    }
}

/// Deterministic identity of disposable metadata for this register family.
#[must_use]
pub fn state_vid(book: Id128, period: &str) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:register-state:native-period:v1");
    h.update(&book.0);
    h.update(&(period.len() as u64).to_le_bytes());
    h.update(period.as_bytes());
    let mut lo = [0; 16];
    lo.copy_from_slice(&h.finalize().0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Native identities cannot be resurrected after deletion. A retained
/// checkpoint head can also hold the disposable FARS header if the original
/// state row was lost; its independent TARGET_REF remains the archive locator.
fn state_row_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<Option<fgdb::VertexRow>, RegisterError> {
    if let Some(row) = db.vertex_at(state_vid(book.book_id, period), at)? {
        return Ok(Some(row));
    }
    Ok(db
        .vertex_at(checkpoint::head_vid(book.book_id, period), at)?
        .filter(|row| prop(row, property::FA_PAYLOAD).is_some()))
}

fn publication_state<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
) -> Result<VId, RegisterError> {
    let primary = state_vid(book.book_id, period);
    let head = checkpoint::head_vid(book.book_id, period);
    if db.vertex(primary)?.is_none() && db.vertex(head)?.is_some() {
        Ok(head)
    } else {
        Ok(primary)
    }
}

fn drift(what: impl Into<String>) -> RegisterError {
    RegisterError::ProjectionDrift(what.into())
}

fn state_digest(book: Id128, period: &str, payload: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:register-state-payload:v1");
    h.update(&book.0);
    h.update(&(period.len() as u64).to_le_bytes());
    h.update(period.as_bytes());
    h.update(payload);
    h.finalize().0
}

const STATE_VERSION: u16 = 2;
const CHECKPOINT_STATE_VERSION: u16 = 3;

fn empty(period: &str) -> Result<Fold, RegisterError> {
    let pending_holds = BTreeMap::new();
    Ok(Fold {
        period: period.into(),
        cells: Vec::new(),
        pending: Vec::new(),
        watermark: None,
        entries: 0,
        fold_digest: crate::digest_of(period, &[], &[], None, [0u8; 32], &pending_holds)?,
        posted_legs_digest: [0u8; 32],
        pending_holds,
    })
}

fn state_header(through: CommitSeq, fold: &Fold, version: u16) -> Writer {
    let mut w = Writer::new();
    w.fixed(b"FARS").u16(version).u64(through.0);
    w.opt(fold.watermark.as_ref(), |w, seq| {
        w.u64(seq.0);
    });
    w.u64(fold.entries)
        .fixed(&fold.fold_digest)
        .fixed(&fold.posted_legs_digest);
    w
}

fn encode(through: CommitSeq, fold: &Fold) -> Result<Vec<u8>, RegisterError> {
    fold.check_pending_hold_limit()?;
    let mut w = state_header(through, fold, STATE_VERSION);
    let holds: Vec<_> = fold.pending_holds.iter().collect();
    w.list(&holds, |w, ((seq, vid), digest)| {
        w.u64(seq.0).u128(vid.0).fixed(*digest);
    });
    w.finish().map_err(RegisterError::Encoding)
}

/// Large continuation state lives in a complete, immutable checkpoint, whose
/// existing object storage chunks the body. The mutable header stays bounded;
/// fragments must never be attached to its repeatedly updated identity.
fn encode_checkpoint(
    through: CommitSeq,
    fold: &Fold,
    reference: CheckpointRef,
) -> Result<Vec<u8>, RegisterError> {
    if reference.through != through {
        return Err(drift("maintenance checkpoint frontier differs"));
    }
    let mut w = state_header(through, fold, CHECKPOINT_STATE_VERSION);
    w.fixed(&reference.body_digest);
    w.finish().map_err(RegisterError::Encoding)
}

fn decode(
    payload: &[u8],
    period: &str,
) -> Result<(CommitSeq, Fold, Option<CheckpointRef>), RegisterError> {
    let read = || -> Result<_, fa_model::DecodeError> {
        let mut r = Reader::new(payload);
        if r.fixed::<4>("register-state.magic")? != *b"FARS" {
            return Err(r.invalid("register-state.format"));
        }
        let version = r.u16("register-state.version")?;
        if !matches!(version, STATE_VERSION | CHECKPOINT_STATE_VERSION) {
            return Err(r.invalid("register-state.format"));
        }
        let through = CommitSeq(r.u64("register-state.through")?);
        let watermark = r.opt("register-state.watermark", |r| {
            Ok(CommitSeq(r.u64("register-state.watermark")?))
        })?;
        let entries = r.u64("register-state.entries")?;
        let fold_digest = r.fixed::<32>("register-state.digest")?;
        let posted_legs_digest = r.fixed::<32>("register-state.posted_legs_digest")?;
        let mut pending_holds = BTreeMap::new();
        let checkpoint = if version == CHECKPOINT_STATE_VERSION {
            Some(CheckpointRef {
                through,
                body_digest: r.fixed("register-state.checkpoint_digest")?,
            })
        } else {
            let holds = r.list(
                fa_model::limits::MAX_BATCH_ENTRIES,
                "register-state.pending_holds",
                |r| {
                    let seq = CommitSeq(r.u64("register-state.hold_seq")?);
                    let vid = VId(r.u128("register-state.hold_vid")?);
                    let digest = r.fixed::<32>("register-state.hold_digest")?;
                    Ok(((seq, vid), digest))
                },
            )?;
            for (key, digest) in holds {
                if key.0 > through
                    || pending_holds
                        .last_key_value()
                        .is_some_and(|(prev, _)| *prev >= key)
                {
                    return Err(r.invalid("register-state.pending_holds"));
                }
                pending_holds.insert(key, digest);
            }
            None
        };
        r.finish()?;
        Ok((
            through,
            watermark,
            entries,
            fold_digest,
            posted_legs_digest,
            pending_holds,
            checkpoint,
        ))
    };
    let (through, watermark, entries, fold_digest, posted_legs_digest, pending_holds, checkpoint) =
        read().map_err(|e| drift(e.to_string()))?;
    if watermark.is_some_and(|w| w > through) {
        return Err(drift("contribution watermark exceeds consumed frontier"));
    }
    Ok((
        through,
        Fold {
            period: period.into(),
            cells: Vec::new(),
            pending: Vec::new(),
            watermark,
            entries,
            fold_digest,
            posted_legs_digest,
            pending_holds,
        },
        checkpoint,
    ))
}

/// Load cells only after their identities, both amount columns, metadata and
/// digest agree. This is cache-integrity checking; verify_period independently
/// proves equality with the journal, including coherently forged cache data.
fn load<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
) -> Result<Option<(CommitSeq, Fold, CanonicalScalar)>, RegisterError> {
    load_in(
        &mut crate::Reads::new(db, book, &[period]),
        Some(cx),
        period,
    )
}

/// Point-read maintenance state loader for caught-up incremental advances
/// (`fa-0hs4.6`). When the latest immutable `RegisterCheckpoint` matches the
/// header's `through` frontier and `fold_digest`, every active period cell is
/// verified via direct point reads (`O(|period_cells|)`) with zero full-book
/// vertex or edge scans. Any missing checkpoint falls back to [`load`]; any
/// cell or header corruption still returns `Err(RegisterError::ProjectionDrift)`.
fn load_for_advance<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
) -> Result<Option<(CommitSeq, Fold, CanonicalScalar, bool)>, RegisterError> {
    let frontier = db.frontier()?;
    let Some(state) = state_row_at(db, book, period, frontier)? else {
        return Ok(None);
    };
    if state.labels != vec![label::REGISTER_STATE]
        || bytes(&state, property::BOOK_ID, "register-state.book")? != book.book_id.0
        || crate::text(&state, property::EFFECTIVE_PERIOD, "register-state.period")? != period
    {
        return Err(drift("maintenance state identity or coordinate"));
    }
    let payload = bytes(&state, property::FA_PAYLOAD, "register-state.payload")?;
    if bytes(&state, property::FA_DIGEST, "register-state.digest")?
        != state_digest(book.book_id, period, &payload)
    {
        return Err(drift("maintenance state checksum"));
    }
    let (through, fold, reference) = decode(&payload, period)?;
    if through > frontier {
        return Err(drift("maintenance cursor exceeds book frontier"));
    }
    match crate::period_at(db, book, period, through) {
        Ok(_) => {}
        Err(RegisterError::InvalidSelection(_)) => {
            return Err(drift("maintenance cursor predates its period"));
        }
        Err(error) => return Err(error),
    }
    let checkpoint_ref = match reference {
        Some(r) => Some(r),
        None => checkpoint::latest_ref(db, cx, book, period, frontier)?
            .filter(|cp_ref| cp_ref.through == through),
    };
    if let Some(cp_ref) = checkpoint_ref {
        let (snapshot, born) = checkpoint::load_with_birth(db, cx, book, period, cp_ref, frontier)?;
        if born <= state.created_at
            && snapshot.through == through
            && snapshot.fold.watermark == fold.watermark
            && snapshot.fold.entries == fold.entries
            && snapshot.fold.fold_digest == fold.fold_digest
            && snapshot.fold.posted_legs_digest == fold.posted_legs_digest
            && (reference.is_some() || snapshot.fold.pending_holds == fold.pending_holds)
        {
            let pvid = fa_model::period_vid(&book.calendar.id, period);
            let mut active_rvids = BTreeSet::new();
            for (key, (posted, pending)) in crate::fold_columns(&snapshot.fold) {
                let rvid = crate::register_vid(book.book_id, key);
                active_rvids.insert(rvid);
                let Some(row) = db.vertex(rvid)? else {
                    return Err(drift(
                        "stored cells disagree with maintenance digest or metadata",
                    ));
                };
                let metadata_ok = row.labels == vec![label::REGISTER]
                    && bytes(&row, property::BOOK_ID, "register.book_id")? == book.book_id.0
                    && bytes(&row, property::ACCOUNT_REF, "register.account_ref")?
                        == key.account.0.to_le_bytes()
                    && crate::int(&row, property::UNIT_ID, "register.unit_id")?
                        == i64::from(key.unit_id)
                    && crate::text(&row, property::EFFECTIVE_PERIOD, "register.period")? == period
                    && u64::try_from(crate::int(&row, property::WATERMARK, "register.watermark")?)
                        .ok()
                        == Some(snapshot.fold.watermark.map_or(0, |s| s.0))
                    && matches!(
                        prop(&row, property::FA_FOLD_DIGEST),
                        Some(CanonicalScalar::Bytes(b)) if b.as_slice() == snapshot.fold.fold_digest
                    );
                if !metadata_ok
                    || crate::stored_values(&row, false)? != Some(posted)
                    || crate::stored_values(&row, true)? != Some(pending)
                    || db.neighbours(rvid, relation::IN_PERIOD)?.as_slice() != [pvid]
                {
                    return Err(drift(
                        "stored cells disagree with maintenance digest or metadata",
                    ));
                }
            }
            // Audit the O(delta) suffix (through, frontier] so phantom REGISTER
            // cells injected for this period, label flips, cell rewrites, or
            // deleted IN_PERIOD edges force a fallback to full `load()`.
            let touches_period_register = |vid: VId| -> Result<bool, RegisterError> {
                let Some(row) = db.vertex(vid)? else {
                    return Ok(true);
                };
                match prop(&row, property::EFFECTIVE_PERIOD) {
                    Some(CanonicalScalar::Text(p)) => Ok(p.as_str() == period),
                    _ => Ok(true),
                }
            };
            let suffix_clean = match db.delta_since(through) {
                Ok(batches) => {
                    let mut cursor = through;
                    let mut clean = true;
                    for batch in batches {
                        let seq = batch.commit_seq();
                        if seq > frontier {
                            break;
                        }
                        if cursor.0.checked_add(1) != Some(seq.0) {
                            clean = false;
                            break;
                        }
                        for coordinate in batch.coordinate_entries() {
                            for delta in &coordinate.rows {
                                match delta {
                                    DeltaRow::CreateVertex { vid, labels, .. } => {
                                        if labels.contains(&label::REGISTER)
                                            && !active_rvids.contains(vid)
                                            && touches_period_register(*vid)?
                                        {
                                            clean = false;
                                            break;
                                        }
                                    }
                                    DeltaRow::LabelMembership {
                                        vid, label, after, ..
                                    } => {
                                        if *label == label::REGISTER
                                            && *after
                                            && !active_rvids.contains(vid)
                                            && touches_period_register(*vid)?
                                        {
                                            clean = false;
                                            break;
                                        }
                                    }
                                    DeltaRow::Property {
                                        elem: ElementId::Vertex(vid),
                                        property,
                                        ..
                                    } => {
                                        if seq != state.created_at
                                            && (active_rvids.contains(vid)
                                                || (*property == property::EFFECTIVE_PERIOD
                                                    && db.vertex(*vid)?.is_none_or(|row| {
                                                        row.labels.contains(&label::REGISTER)
                                                    })
                                                    && touches_period_register(*vid)?))
                                        {
                                            clean = false;
                                            break;
                                        }
                                    }
                                    DeltaRow::DeleteVertex { .. } | DeltaRow::DeleteEdge { .. }
                                        if seq != state.created_at =>
                                    {
                                        clean = false;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            if !clean {
                                break;
                            }
                        }
                        if !clean {
                            break;
                        }
                        cursor = seq;
                    }
                    clean && cursor == frontier
                }
                Err(_) => false,
            };
            if suffix_clean {
                return Ok(Some((
                    through,
                    snapshot.fold,
                    scalar_bytes("register-state.payload", payload)?,
                    true,
                )));
            }
        }
    }
    Ok(load(db, cx, book, period)?.map(|(through, fold, scalar)| (through, fold, scalar, false)))
}

/// Load and validate a maintenance state using the same current projection
/// reads as the rest of its verification. In particular, verifying a book
/// must not rescan all vertices and edges for every period's header before
/// reaching the shared journal-fold and projection checks.
fn load_in<V: asupersync::fs::Vfs + Clone>(
    reads: &mut crate::Reads<'_, V>,
    cx: Option<&QueryCx>,
    period: &str,
) -> Result<Option<(CommitSeq, Fold, CanonicalScalar)>, RegisterError> {
    let (db, book) = (reads.db, reads.book);
    let Some(state) = state_row_at(db, book, period, db.frontier()?)? else {
        return Ok(None);
    };
    if state.labels != vec![label::REGISTER_STATE]
        || bytes(&state, property::BOOK_ID, "register-state.book")? != book.book_id.0
        || crate::text(&state, property::EFFECTIVE_PERIOD, "register-state.period")? != period
    {
        return Err(drift("maintenance state identity or coordinate"));
    }
    let payload = bytes(&state, property::FA_PAYLOAD, "register-state.payload")?;
    if bytes(&state, property::FA_DIGEST, "register-state.digest")?
        != state_digest(book.book_id, period, &payload)
    {
        return Err(drift("maintenance state checksum"));
    }
    let (through, mut fold, reference) = decode(&payload, period)?;
    if through > db.frontier()? {
        return Err(drift("maintenance cursor exceeds book frontier"));
    }
    match crate::period_at(db, book, period, through) {
        Ok(_) => {}
        Err(RegisterError::InvalidSelection(_)) => {
            return Err(drift("maintenance cursor predates its period"));
        }
        Err(error) => return Err(error),
    }
    if let Some(reference) = reference {
        let continuation = match cx {
            Some(cx) => {
                let (snapshot, born) =
                    checkpoint::load_with_birth(db, cx, book, period, reference, db.frontier()?)?;
                if born > state.created_at {
                    return Err(drift(
                        "maintenance header predates its checkpoint publication",
                    ));
                }
                snapshot.fold
            }
            // The legacy verifier checks mutable cells against the journal,
            // without inspecting immutable archives. Obtain hold continuation
            // from that same literal prefix, never from an unchecked object.
            // Contextual verification also validates the exact backing object.
            None => reads.fold_at(period, through)?,
        };
        if continuation.watermark != fold.watermark
            || continuation.entries != fold.entries
            || continuation.fold_digest != fold.fold_digest
            || continuation.posted_legs_digest != fold.posted_legs_digest
        {
            return Err(drift("maintenance checkpoint continuation differs"));
        }
        fold.pending_holds = continuation.pending_holds;
    }
    for row in crate::stored_registers_in(db, book, &fold, reads.current_vertices()?)?.values() {
        let account: [u8; 16] = bytes(row, property::ACCOUNT_REF, "register.account")?
            .try_into()
            .map_err(|_| drift("register account identity"))?;
        let unit_id = u32::try_from(crate::int(row, property::UNIT_ID, "register.unit")?)
            .map_err(|_| drift("register unit identity"))?;
        let key = CellKey {
            account: VId(u128::from_le_bytes(account)),
            unit_id,
            period: period.into(),
        };
        for (pending, column) in [(false, &mut fold.cells), (true, &mut fold.pending)] {
            let (debits, credits, entry_count) = crate::stored_values(row, pending)?
                .ok_or_else(|| drift("missing or malformed register column"))?;
            if debits < 0 || credits < 0 || (entry_count == 0 && (debits != 0 || credits != 0)) {
                return Err(drift("invalid register sums/count"));
            }
            if entry_count != 0 {
                column.push(Cell {
                    key: key.clone(),
                    debits,
                    credits,
                    entry_count,
                });
            }
        }
    }
    fold.cells.sort_by(|a, b| a.key.cmp(&b.key));
    fold.pending.sort_by(|a, b| a.key.cmp(&b.key));
    if crate::digest_of(
        period,
        &fold.cells,
        &fold.pending,
        fold.watermark,
        fold.posted_legs_digest,
        &fold.pending_holds,
    )? != fold.fold_digest
    {
        return Err(drift(
            "stored cells disagree with maintenance digest or metadata",
        ));
    }
    let (rows, memberships) = reads.scans()?;
    if !crate::verify_projection_in(db, book, &fold, rows, memberships)?.is_green() {
        return Err(drift(
            "stored cells disagree with maintenance digest or metadata",
        ));
    }
    Ok(Some((
        through,
        fold,
        scalar_bytes("register-state.payload", payload)?,
    )))
}

/// Independent verification includes the state header, not merely its checksum.
/// A coherently forged cursor or entry count cannot pass a journal refold.
pub(crate) fn verify_state_in<V: asupersync::fs::Vfs + Clone>(
    reads: &mut crate::Reads<'_, V>,
    cx: Option<&QueryCx>,
    period: &str,
) -> Result<(Option<CommitSeq>, Option<String>), RegisterError> {
    match load_in(reads, cx, period) {
        Ok(None) => Ok((None, None)),
        Ok(Some((through, fold, _))) => {
            let truth = reads.fold_at(period, through)?;
            Ok((
                Some(through),
                (fold != truth)
                    .then(|| "maintenance state disagrees with its journal prefix".into()),
            ))
        }
        Err(RegisterError::ProjectionDrift(what))
        | Err(RegisterError::Kernel(KernelError::Corrupt(what))) => Ok((None, Some(what))),
        Err(error) => Err(error),
    }
}

/// What folding the committed suffix after a cursor did.
enum Tail {
    /// Every new entry was folded; this many payloads were decoded, and
    /// this many legs added to cells.
    Applied(usize, u64),
    /// Only a literal fold is exact: a migration run was finalized (its
    /// chunks may precede the cursor), or a pending column overflowed before
    /// the releases later in the suffix.
    Rebuild,
}

/// Fold the committed suffix after `from` into `fold` as of `basis`,
/// decoding only the new Entry payloads (plan §5.3). Maintenance and the
/// head read share it, so both apply one law.
fn apply_tail<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    basis: CommitSeq,
    from: CommitSeq,
    fold: &mut Fold,
) -> Result<Tail, RegisterError> {
    let mut cells: BTreeMap<_, _> = fold
        .cells
        .iter()
        .cloned()
        .map(|c| (c.key.clone(), c))
        .collect();
    let mut pending: BTreeMap<_, _> = fold
        .pending
        .iter()
        .cloned()
        .map(|c| (c.key.clone(), c))
        .collect();
    let mut entries_decoded = 0usize;
    let mut legs_folded = 0u64;
    let mut touched_cells = BTreeSet::new();
    let mut migration_runs = BTreeMap::new();
    for batch in db
        .delta_since(from)?
        .take_while(|batch| batch.commit_seq() <= basis)
    {
        let seq = batch.commit_seq();
        let mut batch_entries = Vec::new();
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                match row {
                    DeltaRow::CreateVertex {
                        vid, labels, props, ..
                    } if labels.contains(&label::ENTRY) => {
                        let root = db.vertex_at(*vid, seq)?.ok_or_else(|| {
                            KernelError::Corrupt("delta Entry lacks its creating row".into())
                        })?;
                        if root.created_at != seq || root.labels != *labels || root.props != *props
                        {
                            return Err(KernelError::Corrupt(
                                "delta Entry differs from its immutable creating row".into(),
                            )
                            .into());
                        }
                        let entry = fa_journal::entry_storage::decode_at(db, &root, basis)?;
                        if entry.proposal.book_id != book.book_id
                            || entry.proposal.branch_id != Id128::TRUNK
                        {
                            return Err(KernelError::Corrupt(
                                "delta Entry coordinate is not this trunk book".into(),
                            )
                            .into());
                        }
                        entries_decoded = entries_decoded
                            .checked_add(1)
                            .ok_or(RegisterError::Overflow)?;
                        batch_entries.push((*vid, entry));
                    }
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        ..
                    } => reject_entry_mutation(db, *vid, seq)?,
                    DeltaRow::DeleteVertex { vid, .. } => reject_entry_mutation(db, *vid, seq)?,
                    DeltaRow::LabelMembership { label: l, .. }
                        if *l == label::ENTRY || *l == label::ENTRY_FRAGMENT =>
                    {
                        return Err(KernelError::Corrupt(
                            "delta changed immutable Entry membership".into(),
                        )
                        .into());
                    }
                    _ => {}
                }
            }
        }
        // A batch can create and resolve a hold at one CommitSeq. Journal
        // identities do not encode the batch's staging order, so install all
        // its holds before applying releases. Posted entries still retain VId
        // order, preserving the literal fold's contribution digest.
        batch_entries
            .sort_by_key(|(vid, entry)| (entry.proposal.class != EntryClass::PENDING, vid.0));
        for (vid, entry) in batch_entries {
            if matches!(
                entry.proposal.control,
                Some(ControlPayload::MigrationControl {
                    kind: fa_journal::migration::kind::FINALIZE,
                    ..
                })
            ) {
                // Finalization activates chunks whose creation may
                // precede our cursor. Rebuild at this basis rather
                // than omit those newly visible old contributions.
                return Ok(Tail::Rebuild);
            }
            if !fa_journal::migration::visible_at(db, &entry, basis, &mut migration_runs)? {
                continue;
            }
            if entry.proposal.class == EntryClass::RESOLUTION {
                release(db, book, vid, &entry, seq, fold, &mut pending)?;
            }
            if entry.proposal.legs.is_empty() || crate::entry_period(book, &entry)? != period {
                continue;
            }
            fold.watermark = Some(fold.watermark.map_or(seq, |w| w.max(seq)));
            for leg in &entry.proposal.legs {
                touched_cells.insert((leg.account_ref, leg.amount.unit.0));
            }
            if entry.proposal.class == EntryClass::PENDING {
                match crate::add_entry(&mut pending, &entry, period, (vid, seq), basis) {
                    Ok(()) => {}
                    // Later resolutions in this same suffix may
                    // release an otherwise overflowing hold. The
                    // literal fold selects unresolved holds at
                    // the target frontier before adding them. A
                    // truly oversized final column still fails.
                    Err(RegisterError::Overflow | RegisterError::Capacity(_)) => {
                        return Ok(Tail::Rebuild);
                    }
                    Err(error) => return Err(error),
                }
                legs_folded = legs_folded
                    .checked_add(entry.proposal.legs.len() as u64)
                    .ok_or(RegisterError::Overflow)?;
                let hold_digest = crate::fold_entry_contributions([0u8; 32], seq, vid, &entry)?;
                if fold.pending_holds.insert((seq, vid), hold_digest).is_some() {
                    return Err(
                        KernelError::Corrupt("duplicate pending hold identity".into()).into(),
                    );
                }
            } else {
                fold.entries = fold.entries.checked_add(1).ok_or(RegisterError::Overflow)?;
                crate::add_entry(&mut cells, &entry, period, (vid, seq), basis)?;
                legs_folded = legs_folded
                    .checked_add(entry.proposal.legs.len() as u64)
                    .ok_or(RegisterError::Overflow)?;
                fold.posted_legs_digest =
                    crate::fold_entry_contributions(fold.posted_legs_digest, seq, vid, &entry)?;
            }
        }
    }
    fa_journal::op_witness::record_register_cell_touch(
        u32::try_from(touched_cells.len()).unwrap_or(u32::MAX),
    );
    fold.cells = cells.into_values().collect();
    fold.pending = pending.into_values().collect();
    fold.fold_digest = crate::digest_of(
        period,
        &fold.cells,
        &fold.pending,
        fold.watermark,
        fold.posted_legs_digest,
        &fold.pending_holds,
    )?;
    Ok(Tail::Applied(entries_decoded, legs_folded))
}

/// Compute a new projection without writing it. Rehydrate checkpoint-opened
/// delta history explicitly; an actually retired cursor triggers a full fold.
pub async fn prepare_advance<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
) -> Result<PreparedAdvance, RegisterError> {
    let basis = db.frontier()?;
    crate::period_at(db, book, period, basis)?;
    let (mut from, mut fold, expected_state, mut recovered_from, mut fast_loaded) =
        match load_for_advance(db, &ctx.query(), book, period)? {
            Some((through, fold, payload, fast)) => (through, fold, Some(payload), None, fast),
            None => match checkpoint::load_latest(db, &ctx.query(), book, period, basis)? {
                Some(checkpoint) => (
                    checkpoint.through,
                    checkpoint.fold,
                    None,
                    Some(checkpoint.through),
                    false,
                ),
                None => (CommitSeq::ORIGIN, empty(period)?, None, None, false),
            },
        };
    let prev_keys: BTreeSet<CellKey> = if fast_loaded {
        fold.cells
            .iter()
            .chain(fold.pending.iter())
            .map(|c| c.key.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    if let Err(error) = db.ensure_delta_window(&ctx.commit(), from).await {
        match error {
            fgdb::RebuildError::Index {
                error: IndexError::CursorRetired { .. },
                ..
            } => {
                // Before scanning the whole journal, check whether a newer
                // immutable RegisterCheckpoint has a retained delta suffix.
                if let Some(cp) = checkpoint::load_latest(db, &ctx.query(), book, period, basis)?
                    && cp.through > from
                    && db
                        .ensure_delta_window(&ctx.commit(), cp.through)
                        .await
                        .is_ok()
                {
                    from = cp.through;
                    fold = cp.fold;
                    recovered_from = Some(cp.through);
                    fast_loaded = false;
                } else {
                    return prepare_rebuild(db, book, period, false);
                }
            }
            other => return Err(fgdb::WriteError::from(other).into()),
        }
    }
    let (entries_decoded, legs_folded) = match apply_tail(db, book, period, basis, from, &mut fold)?
    {
        Tail::Applied(decoded, legs) => (decoded, legs),
        Tail::Rebuild => return prepare_rebuild(db, book, period, false),
    };
    let incremental = fast_loaded && {
        let new_keys: BTreeSet<&CellKey> = fold
            .cells
            .iter()
            .chain(fold.pending.iter())
            .map(|c| &c.key)
            .collect();
        prev_keys.iter().all(|k| new_keys.contains(k))
    };
    // Repeated calls after our own maintenance write must not manufacture
    // an endless stream of empty maintenance commits.
    let wrote = expected_state.is_none() || entries_decoded != 0;
    let through = if wrote { basis } else { from };
    let policy_oid = fa_policy::Steward::embedded()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?
        .policy_oid;
    let decision_card = fa_policy::decide_register_checkpoint_cadence(
        Some(policy_oid),
        policy_oid,
        period,
        from.0,
        through.0,
        entries_decoded as u64,
        fold.entries,
    );
    let decision_card_digest = decision_card.digest().map_err(RegisterError::Encoding)?;
    let checkpoint_cadence = checkpoint_cadence(db, book, &decision_card)?;
    Ok(PreparedAdvance {
        book_id: book.book_id,
        basis,
        basis_root: db.partition_root()?.0,
        state: publication_state(db, book, period)?,
        expected_state,
        reset_checkpoint: false,
        incremental,
        result: Advance {
            period: period.into(),
            from,
            through,
            published_at: basis,
            entries_decoded,
            legs_folded,
            rebuilt: false,
            wrote,
            checkpoint: None,
            checkpoint_cadence,
            recovered_from,
            fold,
            decision_card,
            decision_card_digest,
        },
    })
}

/// The replayable policy decision remains unchanged; retention is a hard
/// upper bound on its chosen commit interval. Day floors are not converted
/// to commits without a time model. Verification errors cannot relax a floor.
fn checkpoint_cadence<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    card: &fa_policy::DecisionCard,
) -> Result<u64, RegisterError> {
    let mut cadence = u64::try_from(card.chosen.parameter)
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| drift("checkpoint policy chose an invalid commit cadence"))?;
    let retention = fa_journal::retention::verify_retention_policies(db, book.book_id)?;
    if !retention.drifts.is_empty() {
        return Err(drift(format!(
            "cannot enforce checkpoint cadence with invalid retention policies: {}",
            retention.drifts.join("; ")
        )));
    }
    for active in &retention.active_policies {
        if let fa_journal::retention::RetentionFloor::Commits(floor) = active.policy.floor {
            if floor == 0 {
                return Err(drift("retention commit floor must be positive"));
            }
            cadence = cadence.min(floor);
        }
    }
    fa_journal::retention::check_checkpoint_cadence(&retention.active_policies, cadence, None)
        .map_err(|refusal| drift(refusal.message))?;
    Ok(cadence)
}

fn reject_entry_mutation<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    seq: CommitSeq,
) -> Result<(), RegisterError> {
    if let Some(before) = seq.0.checked_sub(1)
        && db.vertex_at(vid, CommitSeq(before))?.is_some_and(|r| {
            r.labels.contains(&label::ENTRY) || r.labels.contains(&label::ENTRY_FRAGMENT)
        })
    {
        return Err(KernelError::Corrupt("delta changed an immutable Entry".into()).into());
    }
    Ok(())
}

fn release<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    entry: &Entry,
    seq: CommitSeq,
    fold: &mut Fold,
    pending: &mut BTreeMap<CellKey, Cell>,
) -> Result<(), RegisterError> {
    let target = entry
        .proposal
        .pending
        .as_ref()
        .and_then(|p| p.resolution_of)
        .ok_or_else(|| KernelError::Corrupt("delta resolution has no target".into()))?;
    let (hold, hold_seq) = fa_journal::post::read_entry_at(db, target.vid, seq)?
        .ok_or_else(|| KernelError::Corrupt("delta resolution target missing".into()))?;
    if hold.proposal.class != EntryClass::PENDING
        || hold.entry_digest != target.entry_digest
        || hold_seq > seq
        || vid != fa_journal::rows::resolution_vid(target.vid)
        || hold.proposal.book_id != book.book_id
        || hold.proposal.branch_id != Id128::TRUNK
    {
        return Err(
            KernelError::Corrupt("invalid delta resolution target or identity".into()).into(),
        );
    }
    if crate::entry_period(book, &hold)? != fold.period {
        return Ok(());
    }
    let mut touched = BTreeSet::new();
    for leg in &hold.proposal.legs {
        let key = CellKey {
            account: leg.account_ref,
            unit_id: leg.amount.unit.0,
            period: fold.period.clone(),
        };
        let cell = pending
            .get_mut(&key)
            .ok_or_else(|| drift("released hold is missing from pending cells"))?;
        let value = match leg.side {
            Side::Debit => &mut cell.debits,
            Side::Credit => &mut cell.credits,
        };
        *value = value
            .checked_sub(leg.amount.mantissa)
            .filter(|n| *n >= 0)
            .ok_or_else(|| drift("pending release underflow"))?;
        touched.insert(key);
    }
    for key in touched {
        let cell = pending
            .get_mut(&key)
            .ok_or_else(|| drift("released pending cell missing"))?;
        cell.entry_count = cell
            .entry_count
            .checked_sub(1)
            .ok_or_else(|| drift("pending count underflow"))?;
        if cell.entry_count == 0 {
            if cell.debits != 0 || cell.credits != 0 {
                return Err(drift("released cell has residual amount"));
            }
            pending.remove(&key);
        }
    }
    if !hold.proposal.legs.is_empty() {
        let expected_hold_digest =
            crate::fold_entry_contributions([0u8; 32], hold_seq, target.vid, &hold)?;
        if fold.pending_holds.remove(&(hold_seq, target.vid)) != Some(expected_hold_digest) {
            return Err(drift("released hold is missing from pending digest state"));
        }
        fold.watermark = Some(fold.watermark.map_or(seq, |w| w.max(seq)));
    }
    Ok(())
}

/// The bounded maintenance header at one snapshot. Its cursor can prepare a
/// delta window without loading an immutable body or mutable cells. Neither
/// the checksum nor this locator alone establishes cache integrity.
fn read_header<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    basis: CommitSeq,
) -> Result<Option<(CommitSeq, Fold, Option<CheckpointRef>)>, RegisterError> {
    let Some(state) = state_row_at(db, book, period, basis)? else {
        return Ok(None);
    };
    let payload = match (
        prop(&state, property::BOOK_ID),
        prop(&state, property::EFFECTIVE_PERIOD),
        prop(&state, property::FA_PAYLOAD),
        prop(&state, property::FA_DIGEST),
    ) {
        (
            Some(CanonicalScalar::Bytes(owner)),
            Some(CanonicalScalar::Text(code)),
            Some(CanonicalScalar::Bytes(payload)),
            Some(CanonicalScalar::Bytes(digest)),
        ) if state.labels == vec![label::REGISTER_STATE]
            && owner.as_slice() == &book.book_id.0[..]
            && code.as_str() == period
            && digest.as_slice() == &state_digest(book.book_id, period, payload.as_slice())[..] =>
        {
            payload.as_slice().to_vec()
        }
        _ => return Ok(None),
    };
    let Ok((through, fold, reference)) = decode(&payload, period) else {
        return Ok(None);
    };
    Ok((through <= basis).then_some((through, fold, reference)))
}

/// Legacy context-free readers can consume inline state only. A large state
/// requires its immutable checkpoint to be read with the caller's QueryCx;
/// typed readers already use that checkpoint plus its exact retained tail.
fn servable_state<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    basis: CommitSeq,
) -> Result<Option<(CommitSeq, Fold)>, RegisterError> {
    Ok(read_header(db, book, period, basis)?
        .and_then(|(through, fold, reference)| reference.is_none().then_some((through, fold))))
}

/// The maintenance cursor of `period` when its state could serve a read at
/// the frontier (fa-715); a caller loads the delta window back to it.
pub fn cursor<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
) -> Result<Option<CommitSeq>, RegisterError> {
    Ok(read_header(db, book, period, db.frontier()?)?.map(|(through, _, _)| through))
}

/// Earliest point-addressed cache cursor a report may need. Reading a checkpoint
/// head does not decode its full body. A damaged archive pointer cannot prevent
/// a valid mutable cache from serving; the archive loader reports it if needed.
pub fn cursor_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
) -> Result<Option<CommitSeq>, RegisterError> {
    let state = cursor(db, book, period)?;
    let checkpoint = match checkpoint::latest_ref(db, cx, book, period, db.frontier()?) {
        Ok(reference) => reference.map(|reference| reference.through),
        Err(RegisterError::ProjectionDrift(_)) => None,
        Err(error) => return Err(error),
    };
    Ok(match (state, checkpoint) {
        (Some(state), Some(checkpoint)) => Some(state.min(checkpoint)),
        (state, checkpoint) => state.or(checkpoint),
    })
}

/// A period's fold at a fixed snapshot, served from its maintained cells and
/// the exact tail after their cursor, without writing (plan §5.3, fa-715).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadFold {
    pub fold: Fold,
    /// The maintenance cursor the cells were read at.
    pub served_at: CommitSeq,
    /// Entry payloads decoded for the tail after `served_at`.
    pub tail_entries: usize,
    /// The immutable snapshot actually consumed; `None` denotes mutable cells.
    pub checkpoint: Option<CheckpointRef>,
}

/// Read `period`'s fold at the frontier from its maintained cells plus the
/// exact tail since their cursor. The cells are point reads of the
/// registers of `accounts` in every unit their policies admit, so the cost
/// follows the chart and the tail, not the journal's history; the assembled
/// cells must reproduce the state's fold digest.
///
/// `None` whenever this cannot be served exactly (no or damaged state,
/// drifted cells, a delta window that no longer reaches the cursor, a tail
/// that needs a rebuild); the caller then folds the journal literally. A
/// maintained read never serves a partial answer, and it never repairs: a
/// damaged cache is reported by `verify registers`, not here.
/// Checkpoint-backed FARSv3 states require [`fold_at_with_context`]; this
/// context-free compatibility API returns `None` for the literal fallback.
pub fn head_fold<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    accounts: &[AccountRow],
) -> Result<Option<HeadFold>, RegisterError> {
    fold_at(db, book, period, accounts, db.frontier()?)
}

/// Read the register state and every cell from the same retained snapshot,
/// then apply only contributions through `known_at`. Later maintenance and
/// postings never enter the answer. This uses the substrate's retained MVCC
/// history, not a journaled RegisterCheckpoint; absent or unservable history
/// still returns `None` so the caller can use the authoritative literal fold.
pub fn fold_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    accounts: &[AccountRow],
    known_at: CommitSeq,
) -> Result<Option<HeadFold>, RegisterError> {
    let basis = crate::resolve_known_at(db, Some(known_at))?;
    let Some((through, mut fold)) = servable_state(db, book, period, basis)? else {
        return Ok(None);
    };
    for account in accounts {
        let units: Vec<u32> = match account.unit_policy {
            UnitPolicy::Single(unit) => vec![unit.0],
            UnitPolicy::AnyCurrency | UnitPolicy::AnyUnit => {
                book.units.iter().map(|(id, _)| id.0).collect()
            }
        };
        for unit_id in units {
            let key = CellKey {
                account: account.vid,
                unit_id,
                period: period.into(),
            };
            let Some(row) = db.vertex_at(crate::register_vid(book.book_id, &key), basis)? else {
                continue;
            };
            // A retired cell keeps its identity for reuse and holds nothing;
            // a live cell missing here fails the digest below.
            if !row.labels.contains(&label::REGISTER) {
                continue;
            }
            let identity = row.labels == vec![label::REGISTER]
                && matches!(prop(&row, property::BOOK_ID), Some(CanonicalScalar::Bytes(b)) if b.as_slice() == &book.book_id.0[..])
                && matches!(prop(&row, property::ACCOUNT_REF), Some(CanonicalScalar::Bytes(b)) if b.as_slice() == &account.vid.0.to_le_bytes()[..])
                && matches!(prop(&row, property::UNIT_ID), Some(CanonicalScalar::Int(u)) if *u == i64::from(unit_id))
                && matches!(prop(&row, property::EFFECTIVE_PERIOD), Some(CanonicalScalar::Text(p)) if p.as_str() == period)
                && matches!(prop(&row, property::WATERMARK), Some(CanonicalScalar::Int(w)) if u64::try_from(*w).ok() == Some(fold.watermark.map_or(0, |s| s.0)));
            if !identity {
                return Ok(None);
            }
            for (pending, column) in [(false, &mut fold.cells), (true, &mut fold.pending)] {
                let Ok(Some((debits, credits, entry_count))) = crate::stored_values(&row, pending)
                else {
                    return Ok(None);
                };
                if debits < 0 || credits < 0 || (entry_count == 0 && (debits != 0 || credits != 0))
                {
                    return Ok(None);
                }
                if entry_count != 0 {
                    column.push(Cell {
                        key: key.clone(),
                        debits,
                        credits,
                        entry_count,
                    });
                }
            }
        }
    }
    fold.cells.sort_by(|a, b| a.key.cmp(&b.key));
    fold.pending.sort_by(|a, b| a.key.cmp(&b.key));
    if crate::digest_of(
        period,
        &fold.cells,
        &fold.pending,
        fold.watermark,
        fold.posted_legs_digest,
        &fold.pending_holds,
    )? != fold.fold_digest
    {
        return Ok(None);
    }
    match db.delta_since(through) {
        Ok(_) => {}
        Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let tail_entries = match apply_tail(db, book, period, basis, through, &mut fold)? {
        Tail::Applied(decoded, _) => decoded,
        Tail::Rebuild => return Ok(None),
    };
    Ok(Some(HeadFold {
        fold,
        served_at: through,
        tail_entries,
        checkpoint: None,
    }))
}

/// Prefer the selected snapshot's maintained cells, then the nearest complete
/// checkpoint visible at that same observation frontier. Only a retained exact
/// tail can extend either cache. A missing/retired tail returns `None` for the
/// literal journal fallback. Corrupt checkpoint data cannot supply a balance;
/// independent register verification reports it while reads fold literally.
pub fn fold_at_with_context<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    accounts: &[AccountRow],
    known_at: CommitSeq,
) -> Result<Option<HeadFold>, RegisterError> {
    cx.checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)
        .map_err(KernelError::from)?;
    if let Some(fold) = fold_at(db, book, period, accounts, known_at)? {
        return Ok(Some(fold));
    }
    let basis = crate::resolve_known_at(db, Some(known_at))?;
    // First observe checkpoints visible at `basis` itself so later cache
    // corruption never enters earlier visibility; if none is visible yet
    // (because a checkpoint covering `through <= basis` was published at a
    // later commit `created_at > basis`), walk the immutable checkpoint chain
    // visible at the frontier for the nearest checkpoint with `through <= basis`.
    let checkpoint = match checkpoint::latest_before(db, cx, book, period, basis, basis) {
        Ok(Some(checkpoint)) => Some(checkpoint),
        Ok(None) => {
            let frontier = db.frontier()?;
            if frontier > basis {
                match checkpoint::latest_before(db, cx, book, period, frontier, basis) {
                    Ok(checkpoint) => checkpoint,
                    Err(RegisterError::ProjectionDrift(_))
                    | Err(RegisterError::Kernel(KernelError::Corrupt(_))) => return Ok(None),
                    Err(error) => return Err(error),
                }
            } else {
                None
            }
        }
        Err(RegisterError::ProjectionDrift(_))
        | Err(RegisterError::Kernel(KernelError::Corrupt(_))) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(checkpoint) = checkpoint else {
        return Ok(None);
    };
    let reference = checkpoint.reference();
    let mut fold = checkpoint.fold;
    let tail_entries = if reference.through == basis {
        0
    } else {
        match db.delta_since(reference.through) {
            Ok(_) => {}
            Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        match apply_tail(db, book, period, basis, reference.through, &mut fold)? {
            Tail::Applied(decoded, _) => decoded,
            Tail::Rebuild => return Ok(None),
        }
    };
    Ok(Some(HeadFold {
        fold,
        served_at: reference.through,
        tail_entries,
        checkpoint: Some(reference),
    }))
}

fn prepare_rebuild<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    reset_checkpoint: bool,
) -> Result<PreparedAdvance, RegisterError> {
    let (fold, legs_folded) = crate::fold_period_counted(db, book, period, None)?;
    prepare_fold_inner(db, book, fold, legs_folded, reset_checkpoint)
}

/// Used only with a freshly computed or independently validated literal
/// fold, and the legs that fold added to cells.
pub(crate) fn prepare_fold<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: Fold,
    legs_folded: u64,
) -> Result<PreparedAdvance, RegisterError> {
    prepare_fold_inner(db, book, fold, legs_folded, true)
}

fn prepare_fold_inner<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    fold: Fold,
    legs_folded: u64,
    reset_checkpoint: bool,
) -> Result<PreparedAdvance, RegisterError> {
    let basis = db.frontier()?;
    let state_vid = publication_state(db, book, &fold.period)?;
    let state = db.vertex(state_vid)?;
    if state
        .as_ref()
        .is_some_and(|row| row.labels.iter().any(|l| *l != label::REGISTER_STATE))
    {
        return Err(drift(
            "maintenance identity belongs to an authoritative object",
        ));
    }
    let expected_state = state
        .as_ref()
        .and_then(|row| prop(row, property::FA_PAYLOAD).cloned());
    let policy_oid = fa_policy::Steward::embedded()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?
        .policy_oid;
    let decision_card = fa_policy::decide_register_checkpoint_cadence(
        Some(policy_oid),
        policy_oid,
        &fold.period,
        CommitSeq::ORIGIN.0,
        basis.0,
        0,
        fold.entries,
    );
    let decision_card_digest = decision_card.digest().map_err(RegisterError::Encoding)?;
    let checkpoint_cadence = checkpoint_cadence(db, book, &decision_card)?;
    Ok(PreparedAdvance {
        book_id: book.book_id,
        basis,
        basis_root: db.partition_root()?.0,
        state: state_vid,
        expected_state,
        reset_checkpoint,
        incremental: false,
        result: Advance {
            period: fold.period.clone(),
            from: CommitSeq::ORIGIN,
            through: basis,
            published_at: basis,
            entries_decoded: 0,
            legs_folded,
            rebuilt: true,
            wrote: true,
            checkpoint: None,
            checkpoint_cadence,
            recovered_from: None,
            fold,
            decision_card,
            decision_card_digest,
        },
    })
}

/// Publish cells and their cursor in one substrate write. The private basis
/// check rejects a moving journal; the CAS rejects a changed maintenance state.
pub async fn publish_advance<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    prepared: PreparedAdvance,
) -> Result<Advance, RegisterError> {
    publish_advance_with_crash(db, ctx, book, prepared, None).await
}

/// [`publish_advance`] through the substrate's production crash-point seam,
/// for the lab campaign that crashes the maintainer's one publication at each
/// registered point (fa-0fl). `write_with_crash` with no point is its
/// `write`. A crash point returns `Err`; drop the database and reopen to see
/// what survived.
#[doc(hidden)]
pub async fn publish_advance_with_crash<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    prepared: PreparedAdvance,
    crash_at: Option<fgdb::CrashPoint>,
) -> Result<Advance, RegisterError> {
    publish_advance_in(db, ctx, book, prepared, crash_at, None).await
}

/// [`publish_advance_with_crash`], its registers written among `scans`,
/// the book's current vertices and period memberships, when they are held.
async fn publish_advance_in<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    prepared: PreparedAdvance,
    crash_at: Option<fgdb::CrashPoint>,
    scans: Option<(&crate::RegisterRows, &crate::Memberships)>,
) -> Result<Advance, RegisterError> {
    if prepared.book_id != book.book_id
        || prepared.basis != db.frontier()?
        || prepared.basis_root != db.partition_root()?.0
    {
        return Err(RegisterError::StaleFold);
    }
    let mut result = prepared.result;
    if !result.wrote {
        return Ok(result);
    }
    // Retained history can exceed the live posting path's hold-count limit.
    // Do not send that state through the legacy FARSv2 encoder before choosing
    // its complete checkpoint: the legacy count bound must remain unchanged.
    // Decide before building the write batch so an inline encoding failure does
    // not materialize register writes first.
    let inline_payload = if result.fold.pending_holds.len() <= fa_model::limits::MAX_BATCH_ENTRIES {
        Some(encode(result.through, &result.fold)?)
            .filter(|payload| payload.len() <= fa_journal::object::CHUNK_BYTES)
    } else {
        None
    };
    let checkpoint_backed = inline_payload.is_none();
    let mut batch = match scans {
        Some((rows, memberships)) => {
            crate::materialize_batch_in(db, book, &result.fold, rows, memberships)?
        }
        None if prepared.incremental => {
            crate::materialize_batch_incremental(db, book, &result.fold)?
        }
        None => crate::materialize_batch(db, book, &result.fold)?,
    };
    let state = prepared.state;
    batch.ensure_vertex(state, vec![label::REGISTER_STATE], Vec::new());
    batch.set_vertex_label(state, label::REGISTER_STATE, true);
    batch.set_vertex_property(
        state,
        property::BOOK_ID,
        Some(scalar_bytes("book", book.book_id.0.to_vec())?),
    );
    batch.set_vertex_property(
        state,
        property::EFFECTIVE_PERIOD,
        Some(scalar_text("period", &result.period)?),
    );
    // The immutable body, fragments, discoverable head, cells and cursor are
    // one publication. A dropped/stale preparation cannot expose any of them.
    let latest = if prepared.reset_checkpoint {
        None
    } else {
        checkpoint::latest_ref(db, &ctx.query(), book, &result.period, prepared.basis)?
    };
    let boundary = matches!(
        crate::period_at(db, book, &result.period, result.through)?.kind,
        fa_time::PeriodKind::Opening | fa_time::PeriodKind::Closing
    );
    if checkpoint_backed
        || prepared.reset_checkpoint
        || boundary
        || latest.as_ref().is_none_or(|checkpoint| {
            result.through.0.saturating_sub(checkpoint.through.0) >= result.checkpoint_cadence
        })
    {
        result.checkpoint = Some(
            checkpoint::stage(
                db,
                &ctx.query(),
                book,
                &mut batch,
                result.through,
                &result.fold,
                prepared.reset_checkpoint,
            )?
            .reference(),
        );
    }
    // A large pending-hold map must not be written as a native scalar: its
    // row ceiling is much smaller than the registered complete-state bound.
    // Keep old inline FARSv2 bytes for small states, and use a bounded FARSv3
    // reference to the exact checkpoint staged with this publication otherwise.
    let payload = match inline_payload {
        Some(payload) => payload,
        None => encode_checkpoint(
            result.through,
            &result.fold,
            result
                .checkpoint
                .ok_or_else(|| drift("large maintenance state has no complete checkpoint"))?,
        )?,
    };
    batch.set_vertex_property(
        state,
        property::FA_DIGEST,
        Some(scalar_bytes(
            "register-state.digest",
            state_digest(book.book_id, &result.period, &payload).to_vec(),
        )?),
    );
    batch.compare_and_set_vertex_property(
        state,
        property::FA_PAYLOAD,
        prepared.expected_state,
        scalar_bytes("register-state", payload)?,
        WriteMismatchPolicy::AbortWrite,
    );
    result.published_at = db.write_with_crash(&ctx.commit(), batch, crash_at).await?;
    Ok(result)
}

/// Consume the new entry suffix, then atomically publish native period cells.
pub async fn advance<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
) -> Result<Advance, RegisterError> {
    advance_with_crash(db, ctx, book, period, None).await
}

/// [`advance`] with its publication stopped at `crash_at` (fa-0fl); see
/// [`publish_advance_with_crash`].
#[doc(hidden)]
pub async fn advance_with_crash<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    crash_at: Option<fgdb::CrashPoint>,
) -> Result<Advance, RegisterError> {
    let prepared = prepare_advance(db, ctx, book, period).await?;
    publish_advance_with_crash(db, ctx, book, prepared, crash_at).await
}

/// Discard the cached values and atomically replace them by a literal fold.
/// No journal object is changed or removed. A damaged cache is not an input.
pub async fn rebuild<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
) -> Result<Advance, RegisterError> {
    let prepared = prepare_rebuild(db, book, period, true)?;
    publish_advance(db, ctx, book, prepared).await
}

/// [`rebuild`] of each of `periods`, in order, from one read of the book
/// where that is exact (`SharedRebuild`). Each result, an error included,
/// is the one [`rebuild`] of that period gives at its turn, and the results
/// stop after the first error (fa-rbs3).
pub async fn rebuild_periods<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    periods: &[&str],
) -> Vec<Result<Advance, RegisterError>> {
    let mut shared = SharedRebuild::read(db, book, periods);
    let mut results = Vec::with_capacity(periods.len());
    for period in periods {
        let held = shared.as_mut().and_then(|reads| reads.fold(db, period));
        let result = match (shared.as_mut(), held) {
            (Some(reads), Some((fold, legs))) => reads.rebuild(db, ctx, book, fold, legs).await,
            _ => rebuild(db, ctx, book, period).await,
        };
        let stop = result.is_err();
        results.push(result);
        if stop {
            break;
        }
    }
    results
}

/// Whether [`rebuild_periods`] of `periods` would rebuild them from one
/// shared read rather than each alone. For tests that pin which path ran.
#[doc(hidden)]
#[must_use]
pub fn rebuild_reads_are_shared<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    periods: &[&str],
) -> bool {
    SharedRebuild::read(db, book, periods).is_some()
}

/// What rebuilding several periods reads of the book, read once: every
/// requested period's literal fold from one entry stream, and the current
/// vertices and period memberships, all at `at`.
///
/// It is used only while the frontier is still `at`, the frontier it was
/// read at or the last of its own publications. A period's publication adds
/// no entry and writes only:
/// - its fold's register identities and the stored registers it found;
/// - those registers' period memberships;
/// - its own maintenance state and checkpoint objects. Their labels must be
///   exactly `REGISTER_STATE`, or that period fails before writing.
///
/// So when no register identity belongs to two of the requested periods, a
/// later period's fold, stored registers and memberships, as read here, are
/// exactly what a fresh read returns. Otherwise each period is read alone.
pub(crate) struct SharedRebuild {
    at: CommitSeq,
    folds: crate::PeriodFolds,
    rows: crate::RegisterRows,
    memberships: crate::Memberships,
}

impl SharedRebuild {
    /// `None` unless sharing is exact: two or more distinct periods, the
    /// book read without error, and no register identity, stored or a fold
    /// cell's, that two of the periods would both write.
    pub(crate) fn read<V: asupersync::fs::Vfs + Clone>(
        db: &Database<V>,
        book: &BookContext,
        periods: &[&str],
    ) -> Option<Self> {
        let distinct: BTreeSet<&str> = periods.iter().copied().collect();
        if periods.len() < 2 || distinct.len() != periods.len() {
            return None;
        }
        let at = db.frontier().ok()?;
        let folds = crate::folds_at(db, book, &distinct, at, None);
        let rows = crate::RegisterRows::from_vertices(fa_journal::op_witness::vertices(db).ok()?);
        let memberships = crate::period_memberships(&fa_journal::op_witness::edges(db).ok()?);
        let mut owners: BTreeMap<VId, &str> = BTreeMap::new();
        for (period, fold) in &folds {
            let Ok((fold, _)) = fold else { continue };
            let stored = crate::stored_registers_in(db, book, fold, &rows).ok()?;
            let cells = fold
                .cells
                .iter()
                .chain(&fold.pending)
                .map(|cell| crate::register_vid(book.book_id, &cell.key));
            for vid in stored.into_keys().chain(cells) {
                if owners
                    .insert(vid, period)
                    .is_some_and(|owner| owner != period.as_str())
                {
                    return None;
                }
            }
        }
        Some(Self {
            at,
            folds,
            rows,
            memberships,
        })
    }

    /// The period's fold as read, while the reads still describe the book.
    /// A fold that failed is refolded alone at its turn, so its error is the
    /// one that turn gives.
    pub(crate) fn fold<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        period: &str,
    ) -> Option<(Fold, u64)> {
        if db.frontier().ok()? != self.at {
            return None;
        }
        self.folds.remove(period)?.ok()
    }

    /// [`rebuild`] of the period whose literal `fold` (adding `legs` legs)
    /// [`SharedRebuild::fold`] returned.
    async fn rebuild<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        book: &BookContext,
        fold: Fold,
        legs: u64,
    ) -> Result<Advance, RegisterError> {
        let prepared = prepare_fold_inner(db, book, fold, legs, true)?;
        let scans = Some((&self.rows, &self.memberships));
        let advance = publish_advance_in(db, ctx, book, prepared, None, scans).await?;
        self.at = advance.published_at;
        Ok(advance)
    }

    /// [`crate::materialize`] of the literal `fold` (adding `legs` legs)
    /// that [`SharedRebuild::fold`] returned, with the frontier it leaves.
    pub(crate) async fn materialize<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        book: &BookContext,
        fold: Fold,
        legs: u64,
    ) -> Result<(Fold, CommitSeq), RegisterError> {
        if fold.cells.is_empty()
            && fold.pending.is_empty()
            && db.vertex(state_vid(book.book_id, &fold.period))?.is_none()
            && db
                .vertex(checkpoint::head_vid(book.book_id, &fold.period))?
                .is_none()
            && crate::materialize_batch_in(db, book, &fold, &self.rows, &self.memberships)?
                .is_empty()
        {
            return Ok((fold, db.frontier()?));
        }
        let prepared = prepare_fold(db, book, fold.clone(), legs)?;
        let scans = Some((&self.rows, &self.memberships));
        let advance = publish_advance_in(db, ctx, book, prepared, None, scans).await?;
        self.at = advance.published_at;
        Ok((fold, advance.published_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_formats_preserve_inline_history_and_bound_checkpoint_references() {
        let period = "FY2026-P03";
        let through = CommitSeq(2);
        let mut fold = empty(period).unwrap();
        // Previously persisted FARSv2 with an empty hold list remains exactly
        // the 91-byte format, including its absent-watermark option tag.
        let inline = encode(through, &fold).unwrap();
        assert_eq!(&inline[..6], b"FARS\x02\x00");
        assert_eq!(inline.len(), 91);
        assert_eq!(
            decode(&inline, period).unwrap(),
            (through, fold.clone(), None)
        );

        fold.pending_holds = (0..fa_model::limits::MAX_BATCH_ENTRIES)
            .map(|index| ((CommitSeq(1), VId(index as u128)), [0x12; 32]))
            .collect();
        fold.watermark = Some(CommitSeq(1));
        let large = encode(through, &fold).unwrap();
        assert!(large.len() > 16 * 1024);
        assert_eq!(
            decode(&large, period).unwrap(),
            (through, fold.clone(), None)
        );
        let reference = CheckpointRef {
            through,
            body_digest: [0x34; 32],
        };
        let bounded = encode_checkpoint(through, &fold, reference).unwrap();
        assert_eq!(&bounded[..6], b"FARS\x03\x00");
        assert_eq!(bounded.len(), 127);
        let (decoded_through, decoded, decoded_reference) = decode(&bounded, period).unwrap();
        assert_eq!(decoded_through, through);
        assert_eq!(decoded_reference, Some(reference));
        assert!(
            decoded.pending_holds.is_empty(),
            "the pointer never claims an unchecked hold map"
        );
        assert_eq!(decoded.fold_digest, fold.fold_digest);
        assert!(encode_checkpoint(CommitSeq(3), &fold, reference).is_err());
        assert!(decode(&bounded[..bounded.len() - 1], period).is_err());
        let mut trailing = bounded.clone();
        trailing.push(0);
        assert!(decode(&trailing, period).is_err());
        let mut future_version = bounded;
        future_version[4] = 4;
        assert!(decode(&future_version, period).is_err());

        fold.pending_holds.insert(
            (
                CommitSeq(1),
                VId(fa_model::limits::MAX_BATCH_ENTRIES as u128),
            ),
            [0x56; 32],
        );
        let error = encode(through, &fold).unwrap_err();
        assert!(matches!(
            &error,
            RegisterError::PendingHoldLimit { period: blocked, count }
                if blocked == period && *count == fa_model::limits::MAX_BATCH_ENTRIES + 1
        ));
        assert!(error.to_string().contains("Resolve holds in that period"));

        // Reaching the bound again restores maintenance without altering the
        // persisted header format or relaxing the count limit.
        assert!(fold.pending_holds.pop_last().is_some());
        assert_eq!(encode(through, &fold).unwrap(), large);
    }
}
