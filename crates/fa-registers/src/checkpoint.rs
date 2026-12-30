//! Immutable, complete native-period register snapshots (plan §5.3, fa-9xf9).
//!
//! A checkpoint contains both amount columns and the contribution state needed
//! to continue their exact fold. It is a disposable cache, not independent
//! evidence of a balance: verification refolds the journal at `through`.
//! Roots, fragments and the latest pointer join the caller's existing atomic
//! register publication. Nothing here writes on the posting path or commits.
//! Historical lookup follows point-addressed predecessor references; it never
//! searches the book's vertices. A checkpoint does not restore a retired delta
//! suffix, and consumers must retain their literal fallback for that case.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_journal::object::{self, ObjectKind};
use fa_journal::rows::{prop, scalar_bytes};
use fa_model::limits::{
    MAX_PERIOD_REF_BYTES, MAX_REGISTER_CHECKPOINT_BYTES, MAX_REGISTER_CHECKPOINT_CELLS,
    MAX_REGISTER_CHECKPOINT_PENDING_HOLDS,
};
use fa_model::symbols::{label, property};
use fa_model::{Id128, Reader, Writer, domain_digest};
use fa_money::UnitId;
use fgdb::{Database, WriteBatch, WriteTxnError};
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

use crate::{Cell, CellKey, Fold, RegisterError};

const FORMAT: &[u8] = b"fa:register-checkpoint:v1";
const DEFINITION_FORMAT: &[u8] = b"fa:register-definition:native-period:v1";
const POINTER_FORMAT: &[u8] = b"fa:register-checkpoint-ref:v1";
const CELL_BYTES: usize = 16 + 4 + 16 + 16 + 8;
const HOLD_BYTES: usize = 8 + 16 + 32;
const MAX_DEFINITION_BYTES: usize = DEFINITION_FORMAT.len()
    + 16
    + 16
    + 4
    + MAX_PERIOD_REF_BYTES
    + 4
    + crate::FOLD_DIGEST_DOMAIN.len();

/// A content-bound locator within one book and native-period definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointRef {
    pub through: CommitSeq,
    pub body_digest: [u8; 32],
}

/// Complete state, rather than a reference to mutable Register vertices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub through: CommitSeq,
    pub definition_oid: [u8; 32],
    pub cells_root: [u8; 32],
    /// Distinct keys across posted and pending columns, not column rows.
    pub cell_count: u64,
    pub body_digest: [u8; 32],
    pub previous: Option<CheckpointRef>,
    pub fold: Fold,
    book_id: Id128,
}

fn drift(message: impl Into<String>) -> RegisterError {
    RegisterError::ProjectionDrift(format!("register checkpoint: {}", message.into()))
}

fn context(cx: &QueryCx) -> Result<(), RegisterError> {
    cx.checkpoint()
        .map_err(WriteTxnError::Interrupted)
        .map_err(KernelError::from)?;
    Ok(())
}

fn cache_error(error: KernelError) -> RegisterError {
    match error {
        KernelError::Corrupt(message) => drift(message),
        other => other.into(),
    }
}

fn definition_bytes(book: Id128, period: &str) -> Result<Vec<u8>, RegisterError> {
    if period.is_empty() || period.len() > MAX_PERIOD_REF_BYTES {
        return Err(drift("native-period definition has an invalid period code"));
    }
    let mut writer = Writer::new();
    writer
        .fixed(DEFINITION_FORMAT)
        .fixed(&book.0)
        .fixed(&Id128::TRUNK.0)
        .str(period)
        .bytes(crate::FOLD_DIGEST_DOMAIN);
    writer.finish().map_err(RegisterError::Encoding)
}

/// Identity of the journaled definition bytes embedded in every snapshot.
/// This definition covers native posted/pending period cells only.
pub fn definition_oid(book: Id128, period: &str) -> Result<[u8; 32], RegisterError> {
    Ok(domain_digest(
        b"fa:register-definition:v1",
        &[&definition_bytes(book, period)?],
    ))
}

/// Point-addressable immutable root; the content reference is part of its id.
#[must_use]
pub fn vid(book: Id128, period: &str, reference: CheckpointRef) -> VId {
    let digest = domain_digest(
        b"fa:vid:register-checkpoint:v1",
        &[
            &book.0,
            &(period.len() as u64).to_le_bytes(),
            period.as_bytes(),
            &reference.through.0.to_le_bytes(),
            &reference.body_digest,
        ],
    );
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(low))
}

/// The disposable discovery row is independent of the mutable register
/// header/cells, so their absence does not erase the retained snapshots.
#[must_use]
pub fn head_vid(book: Id128, period: &str) -> VId {
    let digest = domain_digest(
        b"fa:vid:register-checkpoint-head:v1",
        &[
            &book.0,
            &(period.len() as u64).to_le_bytes(),
            period.as_bytes(),
        ],
    );
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(low))
}

fn write_reference(writer: &mut Writer, reference: &CheckpointRef) {
    writer
        .u64(reference.through.0)
        .fixed(&reference.body_digest);
}

fn read_reference(reader: &mut Reader<'_>) -> Result<CheckpointRef, fa_model::DecodeError> {
    Ok(CheckpointRef {
        through: CommitSeq(reader.u64("checkpoint reference through")?),
        body_digest: reader.fixed("checkpoint reference digest")?,
    })
}

fn pointer_bytes(reference: CheckpointRef) -> Result<Vec<u8>, RegisterError> {
    let mut writer = Writer::new();
    writer.fixed(POINTER_FORMAT);
    write_reference(&mut writer, &reference);
    writer.finish().map_err(RegisterError::Encoding)
}

fn read_pointer(bytes: &[u8]) -> Result<CheckpointRef, RegisterError> {
    let read = || -> Result<_, fa_model::DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.fixed::<{ POINTER_FORMAT.len() }>("checkpoint pointer format")? != POINTER_FORMAT
        {
            return Err(reader.invalid("checkpoint pointer format"));
        }
        let reference = read_reference(&mut reader)?;
        reader.finish()?;
        Ok(reference)
    };
    read().map_err(|error| drift(error.to_string()))
}

fn write_cells(writer: &mut Writer, cells: &[Cell]) {
    writer.list(cells, |writer, cell| {
        writer
            .u128(cell.key.account.0)
            .u32(cell.key.unit_id)
            .i128(cell.debits)
            .i128(cell.credits)
            .u64(cell.entry_count);
    });
}

fn columns(fold: &Fold) -> Result<Vec<u8>, RegisterError> {
    let mut writer = Writer::new();
    writer.u8(0);
    write_cells(&mut writer, &fold.cells);
    writer.u8(1);
    write_cells(&mut writer, &fold.pending);
    writer.finish().map_err(RegisterError::Encoding)
}

fn read_cells(reader: &mut Reader<'_>, period: &str) -> Result<Vec<Cell>, fa_model::DecodeError> {
    let count = reader.count(MAX_REGISTER_CHECKPOINT_CELLS, "checkpoint cells")?;
    if count > reader.remaining() / CELL_BYTES {
        return Err(reader.invalid("checkpoint cell bytes"));
    }
    let mut cells = Vec::with_capacity(count);
    for _ in 0..count {
        let cell = Cell {
            key: CellKey {
                account: VId(reader.u128("checkpoint account")?),
                unit_id: reader.u32("checkpoint unit")?,
                period: period.into(),
            },
            debits: reader.i128("checkpoint debits")?,
            credits: reader.i128("checkpoint credits")?,
            entry_count: reader.u64("checkpoint entry count")?,
        };
        if cells
            .last()
            .is_some_and(|previous: &Cell| previous.key >= cell.key)
        {
            return Err(reader.unsorted("checkpoint cell keys"));
        }
        cells.push(cell);
    }
    Ok(cells)
}

/// Exact encoded size, including the body digest. Check this before walking,
/// hashing or cloning a large fold, and before allocating its encoded body.
/// The hold ceiling is only a decode bound; cells and headers consume the same
/// byte budget and can make a smaller hold map too large to checkpoint.
fn bounded_snapshot_len(
    book: Id128,
    fold: &Fold,
    previous: Option<CheckpointRef>,
) -> Result<usize, RegisterError> {
    if fold.cells.len() > MAX_REGISTER_CHECKPOINT_CELLS
        || fold.pending.len() > MAX_REGISTER_CHECKPOINT_CELLS
        || fold.pending_holds.len() > MAX_REGISTER_CHECKPOINT_PENDING_HOLDS
    {
        return Err(drift("complete state exceeds its registered count bounds"));
    }
    // Format, definition length, definition oid, through, predecessor tag,
    // distinct cell count, cells root, watermark tag, contributing entries,
    // fold/posted digests, hold-list count, tagged column-list counts, trailer.
    const FIXED_BYTES: usize =
        FORMAT.len() + 4 + 32 + 8 + 1 + 8 + 32 + 1 + 8 + 32 + 32 + 4 + 2 * (1 + 4) + 32;
    let definition = definition_bytes(book, &fold.period)?;
    let header = FIXED_BYTES
        .checked_add(definition.len())
        .and_then(|bytes| bytes.checked_add(usize::from(previous.is_some()) * (8 + 32)))
        .and_then(|bytes| bytes.checked_add(usize::from(fold.watermark.is_some()) * 8));
    let cells = fold
        .cells
        .len()
        .checked_add(fold.pending.len())
        .and_then(|count| count.checked_mul(CELL_BYTES));
    let holds = fold.pending_holds.len().checked_mul(HOLD_BYTES);
    let bytes = header
        .and_then(|header| cells.and_then(|cells| header.checked_add(cells)))
        .and_then(|bytes| holds.and_then(|holds| bytes.checked_add(holds)))
        .ok_or(RegisterError::Overflow)?;
    if bytes > MAX_REGISTER_CHECKPOINT_BYTES {
        return Err(drift("complete snapshot exceeds its registered byte bound"));
    }
    Ok(bytes)
}

fn validate_fold(through: CommitSeq, fold: &Fold) -> Result<u64, RegisterError> {
    let holds = u64::try_from(fold.pending_holds.len()).map_err(|_| RegisterError::Overflow)?;
    for (cells, entries) in [(&fold.cells, fold.entries), (&fold.pending, holds)] {
        if !cells.windows(2).all(|pair| pair[0].key < pair[1].key)
            || cells.iter().any(|cell| {
                cell.key.period != fold.period
                    || cell.debits < 0
                    || cell.credits < 0
                    || cell.entry_count == 0
                    || cell.entry_count > entries
            })
        {
            return Err(drift("cell order, period, amounts or entry count differs"));
        }
        if cells.is_empty() != (entries == 0) {
            return Err(drift("cell columns and their entry counts disagree"));
        }
    }
    if fold.watermark.is_some_and(|watermark| watermark > through)
        || ((!fold.cells.is_empty() || !fold.pending.is_empty()) && fold.watermark.is_none())
        || fold.pending_holds.keys().any(|(seq, _)| {
            *seq > through || fold.watermark.is_none_or(|watermark| *seq > watermark)
        })
        || (fold.entries == 0 && fold.posted_legs_digest != [0; 32])
    {
        return Err(drift(
            "contribution state exceeds or disagrees with its frontier",
        ));
    }
    let count = fold
        .cells
        .iter()
        .chain(&fold.pending)
        .map(|cell| &cell.key)
        .collect::<BTreeSet<_>>()
        .len();
    if count > MAX_REGISTER_CHECKPOINT_CELLS {
        return Err(drift("distinct cell count exceeds its registered bound"));
    }
    if crate::digest_of(
        &fold.period,
        &fold.cells,
        &fold.pending,
        fold.watermark,
        fold.posted_legs_digest,
        &fold.pending_holds,
    )? != fold.fold_digest
    {
        return Err(drift("complete state does not reproduce its fold digest"));
    }
    u64::try_from(count).map_err(|_| RegisterError::Overflow)
}

impl Checkpoint {
    #[must_use]
    pub fn reference(&self) -> CheckpointRef {
        CheckpointRef {
            through: self.through,
            body_digest: self.body_digest,
        }
    }

    fn build(
        book: Id128,
        through: CommitSeq,
        fold: &Fold,
        previous: Option<CheckpointRef>,
    ) -> Result<Self, RegisterError> {
        if previous.is_some_and(|reference| reference.through >= through) {
            return Err(drift("predecessor does not precede the checkpoint"));
        }
        bounded_snapshot_len(book, fold, previous)?;
        let cell_count = validate_fold(through, fold)?;
        let definition_oid = definition_oid(book, &fold.period)?;
        let cells_root = domain_digest(
            b"fa:register-checkpoint-cells:v1",
            &[&definition_oid, &columns(fold)?],
        );
        let mut checkpoint = Self {
            through,
            definition_oid,
            cells_root,
            cell_count,
            body_digest: [0; 32],
            previous,
            fold: fold.clone(),
            book_id: book,
        };
        let body = checkpoint.body_bytes()?;
        checkpoint.body_digest = domain_digest(b"fa:register-checkpoint-body:v1", &[&body]);
        if body.len().saturating_add(32) > MAX_REGISTER_CHECKPOINT_BYTES {
            return Err(drift("complete snapshot exceeds its registered byte bound"));
        }
        Ok(checkpoint)
    }

    fn body_bytes(&self) -> Result<Vec<u8>, RegisterError> {
        let bytes = bounded_snapshot_len(self.book_id, &self.fold, self.previous)?;
        // Leave room for encode's digest trailer without growing the buffer.
        let mut writer = Writer::with_capacity(bytes);
        writer
            .fixed(FORMAT)
            .bytes(&definition_bytes(self.book_id, &self.fold.period)?)
            .fixed(&self.definition_oid)
            .u64(self.through.0)
            .opt(self.previous.as_ref(), write_reference)
            .u64(self.cell_count)
            .fixed(&self.cells_root)
            .opt(self.fold.watermark.as_ref(), |writer, watermark| {
                writer.u64(watermark.0);
            })
            .u64(self.fold.entries)
            .fixed(&self.fold.fold_digest)
            .fixed(&self.fold.posted_legs_digest);
        let holds: Vec<_> = self.fold.pending_holds.iter().collect();
        writer.list(&holds, |writer, ((seq, entry), digest)| {
            writer.u64(seq.0).u128(entry.0).fixed(*digest);
        });
        writer.fixed(&columns(&self.fold)?);
        writer.finish().map_err(RegisterError::Encoding)
    }

    fn encode(&self) -> Result<Vec<u8>, RegisterError> {
        let mut bytes = self.body_bytes()?;
        bytes.extend_from_slice(&self.body_digest);
        if bytes.len() > MAX_REGISTER_CHECKPOINT_BYTES {
            return Err(drift("complete snapshot exceeds its registered byte bound"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8], book: Id128, period: &str) -> Result<Self, RegisterError> {
        if bytes.len() > MAX_REGISTER_CHECKPOINT_BYTES {
            return Err(drift("snapshot exceeds its registered byte bound"));
        }
        let definition = definition_bytes(book, period)?;
        let read = || -> Result<_, fa_model::DecodeError> {
            let mut reader = Reader::new(bytes);
            if reader.fixed::<{ FORMAT.len() }>("checkpoint format")? != FORMAT
                || reader.bytes(MAX_DEFINITION_BYTES, "checkpoint definition")? != definition
            {
                return Err(reader.invalid("checkpoint format or native-period definition"));
            }
            let definition_oid = reader.fixed("checkpoint definition oid")?;
            let through = CommitSeq(reader.u64("checkpoint through")?);
            let previous = reader.opt("checkpoint predecessor", read_reference)?;
            let cell_count = reader.u64("checkpoint cell count")?;
            let cells_root = reader.fixed("checkpoint cells root")?;
            let watermark = reader.opt("checkpoint watermark", |reader| {
                Ok(CommitSeq(reader.u64("checkpoint watermark")?))
            })?;
            let entries = reader.u64("checkpoint contributing entries")?;
            let fold_digest = reader.fixed("checkpoint fold digest")?;
            let posted_legs_digest = reader.fixed("checkpoint posted contribution digest")?;
            let count = reader.count(
                MAX_REGISTER_CHECKPOINT_PENDING_HOLDS,
                "checkpoint pending holds",
            )?;
            if count > reader.remaining() / HOLD_BYTES {
                return Err(reader.invalid("checkpoint pending hold bytes"));
            }
            let mut pending_holds = BTreeMap::new();
            for _ in 0..count {
                let seq = CommitSeq(reader.u64("checkpoint pending sequence")?);
                let entry = VId(reader.u128("checkpoint pending entry")?);
                let digest = reader.fixed("checkpoint pending contribution digest")?;
                let key = (seq, entry);
                if pending_holds
                    .last_key_value()
                    .is_some_and(|(previous, _)| *previous >= key)
                {
                    return Err(reader.unsorted("checkpoint pending holds"));
                }
                pending_holds.insert(key, digest);
            }
            if reader.u8("checkpoint posted column")? != 0 {
                return Err(reader.invalid("checkpoint posted column"));
            }
            let cells = read_cells(&mut reader, period)?;
            if reader.u8("checkpoint pending column")? != 1 {
                return Err(reader.invalid("checkpoint pending column"));
            }
            let pending = read_cells(&mut reader, period)?;
            let body_digest = reader.fixed("checkpoint body digest")?;
            reader.finish()?;
            Ok(Self {
                through,
                definition_oid,
                cells_root,
                cell_count,
                body_digest,
                previous,
                fold: Fold {
                    period: period.into(),
                    cells,
                    pending,
                    watermark,
                    entries,
                    fold_digest,
                    posted_legs_digest,
                    pending_holds,
                },
                book_id: book,
            })
        };
        let decoded = read().map_err(|error| drift(error.to_string()))?;
        let expected = Self::build(book, decoded.through, &decoded.fold, decoded.previous)?;
        if decoded != expected || decoded.encode()? != bytes {
            return Err(drift("canonical snapshot commitments differ"));
        }
        Ok(decoded)
    }
}

pub(crate) fn load_with_birth<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    reference: CheckpointRef,
    at: CommitSeq,
) -> Result<(Checkpoint, CommitSeq), RegisterError> {
    context(cx)?;
    crate::resolve_known_at(db, Some(at))?;
    let root = vid(book.book_id, period, reference);
    let row = db
        .vertex_at(root, at)?
        .ok_or_else(|| drift("referenced immutable root is absent"))?;
    let before = row
        .created_at
        .0
        .checked_sub(1)
        .map(CommitSeq)
        .ok_or_else(|| drift("root has no original creating commit"))?;
    if row.labels.as_slice() != [label::REGISTER_CHECKPOINT]
        || row.props.len() != 3
        || row.retired_at.is_some()
        || reference.through >= row.created_at
        || !matches!(prop(&row, property::BOOK_ID), Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice() == book.book_id.0)
        || !matches!(prop(&row, property::FA_DIGEST), Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice() == reference.body_digest)
        || db.vertex_at(root, before)?.is_some()
        || db.vertex_at(root, row.created_at)?.as_ref() != Some(&row)
    {
        return Err(drift(
            "root identity, coordinate or immutable birth differs",
        ));
    }
    let bytes = object::read(
        db,
        cx,
        book.book_id,
        &row,
        label::REGISTER_CHECKPOINT,
        ObjectKind::RegisterCheckpoint,
        at,
        MAX_REGISTER_CHECKPOINT_BYTES,
    )
    .map_err(cache_error)?;
    let checkpoint = Checkpoint::decode(&bytes, book.book_id, period)?;
    if checkpoint.reference() != reference
        || checkpoint
            .fold
            .cells
            .iter()
            .chain(&checkpoint.fold.pending)
            .any(|cell| book.units.get(UnitId(cell.key.unit_id)).is_none())
    {
        return Err(drift("reference or native unit definition differs"));
    }
    Ok((checkpoint, row.created_at))
}

/// Load one immutable root and all its chunks at the same storage snapshot.
/// This establishes cache integrity; it does not refold the journal.
pub fn load<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    reference: CheckpointRef,
    at: CommitSeq,
) -> Result<Checkpoint, RegisterError> {
    load_with_birth(db, cx, book, period, reference, at).map(|(checkpoint, _)| checkpoint)
}

fn read_head<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<Option<(CheckpointRef, CommitSeq)>, RegisterError> {
    context(cx)?;
    crate::resolve_known_at(db, Some(at))?;
    let Some(state) = db.vertex_at(head_vid(book.book_id, period), at)? else {
        return Ok(None);
    };
    if state.labels.as_slice() != [label::REGISTER_STATE]
        || !matches!(prop(&state, property::BOOK_ID), Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice() == book.book_id.0)
        || !matches!(prop(&state, property::EFFECTIVE_PERIOD), Some(CanonicalScalar::Text(code)) if code.as_str() == period)
    {
        return Err(drift("latest pointer's maintenance coordinate differs"));
    }
    let encoded = prop(&state, property::TARGET_REF)
        .ok_or_else(|| drift("checkpoint head has no latest pointer"))?;
    let CanonicalScalar::Bytes(encoded) = encoded else {
        return Err(drift("latest pointer is not canonical bytes"));
    };
    let reference = read_pointer(encoded.as_slice())?;
    if reference.through >= state.created_at {
        return Err(drift(
            "latest pointer's frontier does not precede publication",
        ));
    }
    Ok(Some((reference, state.created_at)))
}

/// Read only the bounded latest pointer, for preparing an unloaded delta
/// window. This does not load or validate the full checkpoint: a consumer must
/// still use `load` before accepting any cached accounting state.
pub fn latest_ref<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<Option<CheckpointRef>, RegisterError> {
    read_head(db, cx, book, period, at).map(|head| head.map(|(reference, _)| reference))
}

/// Read the pointer on the dedicated checkpoint-head maintenance row. Its
/// absence returns `None`; existing FARSv2 register headers are unchanged.
pub fn load_latest<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<Option<Checkpoint>, RegisterError> {
    let Some((reference, pointer_at)) = read_head(db, cx, book, period, at)? else {
        return Ok(None);
    };
    let (checkpoint, born) = load_with_birth(db, cx, book, period, reference, at)?;
    if born > pointer_at {
        return Err(drift("latest pointer predates its checkpoint publication"));
    }
    Ok(Some(checkpoint))
}

/// The journal prefixes verifying `period` refolds: up to its maintenance
/// cursor, or up to `at`, the head, where it has none that can be read, and
/// up to the input frontier of every retained checkpoint. A
/// caller loads the delta window back to the shortest, so that one read of
/// the journal answers for all of them. A chain that breaks off ends here
/// where the verification, which reports the break, ends as well.
pub fn refolded_prefixes<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<BTreeSet<CommitSeq>, RegisterError> {
    let cursor = crate::maintainer::cursor(db, book, period).ok().flatten();
    let mut prefixes = BTreeSet::from([cursor.unwrap_or(at)]);
    let mut next = load_latest(db, cx, book, period, at);
    loop {
        let checkpoint = match next {
            Ok(Some(checkpoint)) => checkpoint,
            Ok(None)
            | Err(RegisterError::ProjectionDrift(_))
            | Err(RegisterError::Kernel(KernelError::Corrupt(_))) => return Ok(prefixes),
            Err(error) => return Err(error),
        };
        prefixes.insert(checkpoint.through);
        // decode/build already enforce strict decrease, so this walk ends.
        next = match checkpoint.previous {
            Some(previous) => load(db, cx, book, period, previous, at).map(Some),
            None => Ok(None),
        };
    }
}

/// Find the nearest complete snapshot through `target`, observing storage at
/// `at`. A checkpoint may be published after its input frontier. Its storage
/// visibility and the report's known-at are therefore distinct coordinates.
/// Lookup work is proportional to predecessor checkpoints visited, with a
/// cancellation checkpoint per hop; journal history is never scanned here.
pub fn latest_before<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
    target: CommitSeq,
) -> Result<Option<Checkpoint>, RegisterError> {
    if target > at {
        return Err(RegisterError::InvalidSelection(
            "checkpoint target exceeds its storage snapshot".into(),
        ));
    }
    let Some(mut checkpoint) = load_latest(db, cx, book, period, at)? else {
        return Ok(None);
    };
    while checkpoint.through > target {
        let Some(previous) = checkpoint.previous else {
            return Ok(None);
        };
        // decode/build already enforce strict decrease, so this walk cannot
        // cycle or skip a malformed link under a later valid checkpoint.
        checkpoint = load(db, cx, book, period, previous, at)?;
    }
    Ok(Some(checkpoint))
}

/// Stage an immutable snapshot, its fragments and the latest pointer in the
/// caller's existing register publication. The caller owns authority, an
/// independently validated fold, the unchanged journal basis and publication
/// of the matching cells/FARS header in this same batch.
///
/// `reset_chain` is for an explicit literal repair: it starts a new chain
/// without trusting the old pointer or predecessor. Old immutable objects are
/// preserved. Ordinary advances refuse a malformed predecessor.
#[allow(clippy::too_many_arguments)]
pub fn stage<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    batch: &mut WriteBatch,
    through: CommitSeq,
    fold: &Fold,
    reset_chain: bool,
) -> Result<Checkpoint, RegisterError> {
    context(cx)?;
    let at = db.frontier()?;
    if through > at {
        return Err(RegisterError::StaleFold);
    }
    crate::period_at(db, book, &fold.period, through)?;
    if fold
        .cells
        .iter()
        .chain(&fold.pending)
        .any(|cell| book.units.get(UnitId(cell.key.unit_id)).is_none())
    {
        return Err(drift("snapshot uses an unregistered native unit"));
    }
    let head = head_vid(book.book_id, &fold.period);
    if db.vertex(head)?.is_some_and(|row| {
        row.labels
            .iter()
            .any(|label| *label != label::REGISTER_STATE)
    }) {
        return Err(drift(
            "checkpoint head also belongs to an authoritative object",
        ));
    }
    let previous = if reset_chain {
        None
    } else {
        load_latest(db, cx, book, &fold.period, at)?.map(|checkpoint| checkpoint.reference())
    };
    let checkpoint = Checkpoint::build(book.book_id, through, fold, previous)?;
    let root = vid(book.book_id, &fold.period, checkpoint.reference());
    if db.vertex(root)?.is_some() {
        if load(db, cx, book, &fold.period, checkpoint.reference(), at)? != checkpoint {
            return Err(drift("existing immutable root differs"));
        }
    } else {
        let bytes = checkpoint.encode()?;
        object::stage(
            cx,
            batch,
            book.book_id,
            root,
            label::REGISTER_CHECKPOINT,
            ObjectKind::RegisterCheckpoint,
            &bytes,
        )
        .map_err(cache_error)?;
        batch.create_vertex(
            root,
            vec![label::REGISTER_CHECKPOINT],
            vec![
                (
                    property::BOOK_ID,
                    scalar_bytes("checkpoint book", book.book_id.0.to_vec())?,
                ),
                (
                    property::FA_PAYLOAD,
                    scalar_bytes(
                        "checkpoint body",
                        object::payload(ObjectKind::RegisterCheckpoint, &bytes)?,
                    )?,
                ),
                (
                    property::FA_DIGEST,
                    scalar_bytes("checkpoint digest", checkpoint.body_digest.to_vec())?,
                ),
            ],
        );
    }
    batch.ensure_vertex(head, vec![label::REGISTER_STATE], Vec::new());
    batch.set_vertex_label(head, label::REGISTER_STATE, true);
    batch.set_vertex_property(
        head,
        property::BOOK_ID,
        Some(scalar_bytes(
            "checkpoint head book",
            book.book_id.0.to_vec(),
        )?),
    );
    batch.set_vertex_property(
        head,
        property::EFFECTIVE_PERIOD,
        Some(fa_journal::rows::scalar_text(
            "checkpoint head period",
            &fold.period,
        )?),
    );
    batch.set_vertex_property(
        head,
        property::TARGET_REF,
        Some(scalar_bytes(
            "latest register checkpoint",
            pointer_bytes(checkpoint.reference())?,
        )?),
    );
    Ok(checkpoint)
}

#[cfg(test)]
#[path = "checkpoint/tests.rs"]
mod tests;

#[cfg(test)]
mod acceptance_helpers {
    use asupersync::Budget;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use fa_journal::evidence::{Document, add_document};
    use fa_journal::genesis::{
        AccountSpec, BookContext, BookSpec, TimeZonePolicy, UnitPolicy, create_book,
        create_periods, install_chart,
    };
    use fa_journal::{Capability, PostRequest, post, transition_period};
    use fa_model::{
        AccountType, EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128,
        LegPayload, Oid, SealKey, SymbolTable, account_vid,
    };
    use fa_money::{Amount, Side, UnitRegistry};
    use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
    use fgdb::{Database, DatabaseKeys, MemVfs};
    use fgdb_types::VId;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    pub(super) const PRINCIPAL: VId = VId(7);
    pub(super) const PERIOD: &str = "FY2026-P03";

    pub(super) fn db_keys() -> DatabaseKeys {
        DatabaseKeys::new(
            [0x61; 32],
            DatabaseSecurityNamespaceId([0x62; 32]),
            [0x63; 32],
        )
    }

    pub(super) struct Fixture {
        pub(super) runtime: Runtime,
        pub(super) root: asupersync::Cx,
        pub(super) db: Database<MemVfs>,
        pub(super) vfs: MemVfs,
        pub(super) book: BookContext,
        pub(super) evidence: EvidenceRef,
        pub(super) seq: u8,
    }

    impl Fixture {
        pub(super) fn new() -> Self {
            let runtime = RuntimeBuilder::new().build().expect("runtime");
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let vfs = MemVfs::new().expect("mem vfs");
            let dir = vfs.database_dir();
            let mut db = runtime
                .block_on(Database::create_with_vfs(
                    &ctx.commit(),
                    vfs.clone(),
                    dir,
                    db_keys(),
                ))
                .expect("create_with_vfs");
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").expect("USD");
            let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("calendar");
            let book_id = Id128([0x49; 16]);
            let spec = BookSpec {
                book_id,
                name: "Checkpoint Co".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: Some(TimeZonePolicy::Utc),
                entities: Vec::new(),
                opening_date: None,
            };
            let symbols = SymbolTable::compiled();
            runtime
                .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
                .expect("create_book");
            let book = BookContext {
                book_id,
                calendar,
                units,
                seal_key: SealKey([0x21; 32]),
                symbols,
            };
            let jan1 = DateDay::from_ymd(2026, 1, 1).expect("jan1");
            let chart = vec![
                AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "6000".into(),
                    name: "Expense".into(),
                    account_type: AccountType::EXPENSE.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
            ];
            let chart_desc =
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [1; 32], [1; 24]);
            runtime
                .block_on(install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &chart,
                    PRINCIPAL,
                    jan1,
                    b"chart",
                    chart_desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).expect("cap"),
                ))
                .expect("install_chart")
                .expect("chart admitted");
            let periods_desc = Erasable::seal(
                &"periods".to_string(),
                None,
                &book.seal_key,
                [2; 32],
                [2; 24],
            );
            runtime
                .block_on(create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    PRINCIPAL,
                    periods_desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).expect("cap"),
                ))
                .expect("create_periods")
                .expect("periods admitted");
            let open_desc =
                Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [3; 24]);
            runtime
                .block_on(transition_period(
                    &mut db,
                    &ctx,
                    &book,
                    PERIOD,
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-p03",
                    open_desc,
                    &Capability::embedded(PRINCIPAL, &["close"]).expect("cap"),
                    &[],
                ))
                .expect("transition_period")
                .expect("period opened");
            let doc = Document {
                book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"checkpoint-voucher".to_vec(),
            };
            runtime
                .block_on(add_document(&mut db, &ctx, &book, &doc))
                .expect("add_document")
                .expect("doc admitted");
            let evidence = doc.evidence_ref(1);
            Self {
                runtime,
                root,
                db,
                vfs,
                book,
                evidence,
                seq: 10,
            }
        }

        pub(super) fn ctx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        pub(super) fn post_expense(&mut self, cents: i128, key: &str) {
            self.seq = self.seq.wrapping_add(1);
            let usd = self.book.units.lookup("USD").expect("USD");
            let legs = vec![
                LegPayload::simple(
                    Side::Debit,
                    account_vid(self.book.book_id, "6000"),
                    Amount::new(usd, cents),
                ),
                LegPayload::simple(
                    Side::Credit,
                    account_vid(self.book.book_id, "1000"),
                    Amount::new(usd, cents),
                ),
            ];
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: DateDay::from_ymd(2026, 3, 10).expect("date"),
                document_date: Some(DateDay::from_ymd(2026, 3, 10).expect("date")),
                description: Erasable::seal(
                    &key.to_string(),
                    None,
                    &self.book.seal_key,
                    [self.seq; 32],
                    [self.seq; 24],
                ),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).expect("balanced"),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.as_bytes().to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([self.seq; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![self.evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let ctx = self.ctx();
            let req = PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: Capability::embedded(PRINCIPAL, &["post"]).expect("cap"),
            };
            self.runtime
                .block_on(post(&mut self.db, &ctx, &self.book, req))
                .expect("post")
                .expect("post admitted");
        }
    }
}

#[cfg(test)]
#[test]
fn known_at_read_folds_from_nearest_checkpoint() {
    use acceptance_helpers::{Fixture, PERIOD};
    use fa_model::symbols::relation;

    let mut f = Fixture::new();
    for i in 0..12 {
        f.post_expense(1_000 + i, &format!("cp1-entry-{i}"));
    }
    let ctx = f.ctx();
    let adv1 = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("first advance");
    let cp1 = adv1
        .checkpoint
        .expect("first advance publishes checkpoint 1");
    assert_eq!(adv1.fold.entries, 12);

    // Remove the mutable register state before the target coordinate. A
    // retained snapshot keeps showing state that is deleted after it, so only
    // this order makes the historical read below use the checkpoint chain
    // plus the exact delta tail.
    let mut drop_state = WriteBatch::new(relation::IN_PERIOD);
    drop_state.delete_vertex(crate::maintainer::state_vid(f.book.book_id, PERIOD));
    f.runtime
        .block_on(f.db.write(&ctx.commit(), drop_state))
        .expect("drop mutable state");

    // Post 3 more entries and record our target historical known-at coordinate.
    for i in 0..3 {
        f.post_expense(2_000 + i, &format!("mid-tail-{i}"));
    }
    let target_seq = f.db.frontier().expect("target frontier");

    // Post 5 more entries and advance again. The advance publishes a second
    // checkpoint after target_seq, chained to the first.
    for i in 0..5 {
        f.post_expense(3_000 + i, &format!("after-target-{i}"));
    }
    let adv2 = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("second advance");
    assert_eq!(adv2.recovered_from, Some(cp1.through));
    assert_eq!(adv2.fold.entries, 20);
    let cp2 = load_latest(&f.db, &ctx.query(), &f.book, PERIOD, adv2.published_at)
        .expect("load cp2")
        .expect("second advance publishes checkpoint 2");
    assert_eq!(Some(cp2.reference()), adv2.checkpoint);
    assert!(cp2.through > target_seq);
    assert_eq!(cp2.previous, Some(cp1));

    let accounts = fa_journal::genesis::list_accounts(&f.db).expect("accounts");
    // 1. Mid-history known-at read folds ONLY the 3 tail entries after cp1 (not all 15).
    let served = crate::maintainer::fold_at_with_context(
        &f.db,
        &ctx.query(),
        &f.book,
        PERIOD,
        &accounts,
        target_seq,
    )
    .expect("fold_at_with_context")
    .expect("served from cp1 + 3-entry tail");
    assert_eq!(served.checkpoint, Some(cp1));
    assert_eq!(served.served_at, cp1.through);
    assert_eq!(served.tail_entries, 3);
    assert_eq!(
        served.fold,
        crate::fold_period_at(&f.db, &f.book, PERIOD, Some(target_seq)).expect("literal fold")
    );

    // 2. Exact checkpoint-frontier read (where cp1 was published at created_at > cp1.through)
    //    walks back from cp2 to cp1 and decodes 0 tail entries.
    let at_cp1 = crate::maintainer::fold_at_with_context(
        &f.db,
        &ctx.query(),
        &f.book,
        PERIOD,
        &accounts,
        cp1.through,
    )
    .expect("fold at cp1")
    .expect("served from cp1 with zero tail");
    assert_eq!(at_cp1.checkpoint, Some(cp1));
    assert_eq!(at_cp1.served_at, cp1.through);
    assert_eq!(at_cp1.tail_entries, 0);
    assert_eq!(at_cp1.fold, adv1.fold);
}

#[cfg(test)]
#[test]
fn retired_cursor_rebuilds_from_checkpoint() {
    use acceptance_helpers::{Fixture, PERIOD};
    use fa_model::symbols::relation;

    let mut f = Fixture::new();
    for i in 0..6 {
        f.post_expense(1_500 + i, &format!("retire-base-{i}"));
    }
    let ctx = f.ctx();
    let first = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("initial advance");
    let cp1 = first.checkpoint.expect("initial checkpoint");

    for i in 0..2 {
        f.post_expense(4_000 + i, &format!("retire-tail-{i}"));
    }

    // Retire/lose the mutable RegisterState cursor while keeping the immutable checkpoint.
    let mut lose_cursor = WriteBatch::new(relation::IN_PERIOD);
    lose_cursor.delete_vertex(crate::maintainer::state_vid(f.book.book_id, PERIOD));
    f.runtime
        .block_on(f.db.write(&ctx.commit(), lose_cursor))
        .expect("retire mutable cursor");

    let recovered = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("recover from checkpoint");
    assert_eq!(recovered.recovered_from, Some(cp1.through));
    assert_eq!(recovered.from, cp1.through);
    assert_eq!(
        recovered.entries_decoded, 2,
        "must fold only the 2 tail entries after the checkpoint, not all 8"
    );
    assert!(
        !recovered.rebuilt,
        "checkpoint recovery avoids full journal refold"
    );
    assert_eq!(
        recovered.fold,
        crate::fold_period(&f.db, &f.book, PERIOD).expect("literal truth")
    );
    let verified = crate::verify_period_with_context(&f.db, &ctx.query(), &f.book, PERIOD)
        .expect("verify_period_with_context");
    assert!(verified.is_green(), "{verified:?}");
}

#[cfg(test)]
#[test]
fn tampered_checkpoint_fails_verify() {
    use acceptance_helpers::{Fixture, PERIOD};
    use fa_model::symbols::relation;

    // Case 1: direct byte/cells_root corruption on an immutable checkpoint root fails verify.
    let mut f = Fixture::new();
    for i in 0..3 {
        f.post_expense(5_000 + i, &format!("tamper-raw-{i}"));
    }
    let ctx = f.ctx();
    let adv = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("advance");
    let cp = adv.checkpoint.expect("checkpoint");
    assert!(
        crate::verify_period_with_context(&f.db, &ctx.query(), &f.book, PERIOD)
            .expect("verify clean")
            .is_green()
    );

    let root_vid = vid(f.book.book_id, PERIOD, cp);
    let row =
        f.db.vertex(root_vid)
            .expect("read root")
            .expect("root exists");
    let Some(CanonicalScalar::Bytes(tampered_payload)) = prop(&row, property::FA_PAYLOAD).cloned()
    else {
        panic!("checkpoint root lacks FA_PAYLOAD bytes");
    };
    let mut tampered_payload = tampered_payload.as_slice().to_vec();
    let mid = tampered_payload.len() / 2;
    tampered_payload[mid] ^= 0xFF;
    let mut corrupt = WriteBatch::new(relation::IN_PERIOD);
    corrupt.set_vertex_property(
        root_vid,
        property::FA_PAYLOAD,
        Some(scalar_bytes("tampered checkpoint", tampered_payload).expect("scalar")),
    );
    f.runtime
        .block_on(f.db.write(&ctx.commit(), corrupt))
        .expect("write tamper");

    let verified = crate::verify_period_with_context(&f.db, &ctx.query(), &f.book, PERIOD)
        .expect("verify tampered");
    assert!(
        !verified.is_green(),
        "tampered checkpoint must fail verification"
    );
    assert_eq!(verified.cache_status, crate::CacheStatus::Corrupt);
    assert!(verified.verified_through.is_none());
    assert!(!verified.projection_errors.is_empty());

    // Case 2: coherently resealed checkpoint claiming an old fold at a newer frontier fails refold.
    let mut f2 = Fixture::new();
    f2.post_expense(10_000, "forged-base");
    let ctx2 = f2.ctx();
    let old = f2
        .runtime
        .block_on(crate::maintainer::advance(
            &mut f2.db, &ctx2, &f2.book, PERIOD,
        ))
        .expect("old advance");
    f2.post_expense(2_500, "forged-truth");
    let current = f2
        .runtime
        .block_on(crate::maintainer::advance(
            &mut f2.db, &ctx2, &f2.book, PERIOD,
        ))
        .expect("current advance");
    assert_ne!(old.fold, current.fold);
    let frontier = f2.db.frontier().expect("frontier");
    let mut forged_batch = WriteBatch::new(relation::IN_PERIOD);
    let _forged = stage(
        &f2.db,
        &ctx2.query(),
        &f2.book,
        &mut forged_batch,
        frontier,
        &old.fold,
        false,
    )
    .expect("stage forged checkpoint");
    f2.runtime
        .block_on(f2.db.write(&ctx2.commit(), forged_batch))
        .expect("publish forged checkpoint");

    let verified2 = crate::verify_period_with_context(&f2.db, &ctx2.query(), &f2.book, PERIOD)
        .expect("verify forged");
    assert!(!verified2.is_green());
    assert_eq!(verified2.cache_status, crate::CacheStatus::Corrupt);
    assert!(
        verified2
            .projection_errors
            .iter()
            .any(|e| e.contains("disagrees with its independently refolded journal prefix")),
        "{:?}",
        verified2.projection_errors
    );
}

#[cfg(test)]
#[test]
fn crash_before_publication_keeps_previous() {
    use acceptance_helpers::{Fixture, PERIOD, db_keys};

    let mut f = Fixture::new();
    for i in 0..3 {
        f.post_expense(2_500 + i, &format!("crash-base-{i}"));
    }
    let ctx = f.ctx();
    let first = f
        .runtime
        .block_on(crate::maintainer::advance(&mut f.db, &ctx, &f.book, PERIOD))
        .expect("first advance");
    let cp1 = first.checkpoint.expect("first checkpoint");
    let expected_cp1 = load_latest(&f.db, &ctx.query(), &f.book, PERIOD, first.published_at)
        .expect("load_latest")
        .expect("cp1 exists");
    assert_eq!(expected_cp1.reference(), cp1);

    // Post 2 more entries and crash right before publishing the next checkpoint.
    for i in 0..2 {
        f.post_expense(3_100 + i, &format!("crash-tail-{i}"));
    }
    let before_crash = f.db.frontier().expect("frontier before crash");
    let prepared = f
        .runtime
        .block_on(crate::maintainer::prepare_advance(
            &mut f.db, &ctx, &f.book, PERIOD,
        ))
        .expect("prepare_advance");
    assert!(
        f.runtime
            .block_on(crate::maintainer::publish_advance_with_crash(
                &mut f.db,
                &ctx,
                &f.book,
                prepared,
                Some(fgdb::CrashPoint::BeforeCapsule),
            ))
            .is_err(),
        "injected CrashPoint::BeforeCapsule must abort publication"
    );

    // Drop the crashed handle and reopen from the exact MemVfs store.
    let Fixture {
        runtime,
        root,
        db,
        vfs,
        book,
        ..
    } = f;
    drop(db);
    let ctx2 = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
    let mut reopened = runtime
        .block_on(Database::open_with_vfs(
            &ctx2.commit(),
            vfs.clone(),
            vfs.database_dir(),
            db_keys(),
        ))
        .expect("reopen after crash");
    assert_eq!(
        reopened.frontier().expect("reopened frontier"),
        before_crash
    );

    // The previous checkpoint remains authoritative and uncorrupted.
    let latest_after_crash = load_latest(&reopened, &ctx2.query(), &book, PERIOD, before_crash)
        .expect("load_latest after crash")
        .expect("previous checkpoint still authoritative");
    assert_eq!(latest_after_crash, expected_cp1);

    // A reopened database has not loaded the commits after the last
    // publication. The read says so instead of answering without them.
    let accounts = fa_journal::genesis::list_accounts(&reopened).expect("accounts");
    assert_eq!(
        crate::maintainer::fold_at_with_context(
            &reopened,
            &ctx2.query(),
            &book,
            PERIOD,
            &accounts,
            before_crash,
        )
        .expect("read before the tail is loaded"),
        None
    );
    runtime
        .block_on(reopened.ensure_delta_window(&ctx2.commit(), cp1.through))
        .expect("load the tail after the previous publication");
    let served = crate::maintainer::fold_at_with_context(
        &reopened,
        &ctx2.query(),
        &book,
        PERIOD,
        &accounts,
        before_crash,
    )
    .expect("fold_at_with_context after crash")
    .expect("served from the previous publication + tail");
    assert_eq!(served.served_at, cp1.through);
    assert_eq!(served.tail_entries, 2);
    assert_eq!(
        served.fold,
        crate::fold_period(&reopened, &book, PERIOD).expect("truth")
    );

    // Clean advance after recovery succeeds and verifies green.
    let recovered = runtime
        .block_on(crate::maintainer::advance(
            &mut reopened,
            &ctx2,
            &book,
            PERIOD,
        ))
        .expect("clean advance after crash");
    assert_eq!(
        recovered.fold,
        crate::fold_period(&reopened, &book, PERIOD).expect("truth")
    );
    let verified = crate::verify_period_with_context(&reopened, &ctx2.query(), &book, PERIOD)
        .expect("verify after recovery");
    assert!(verified.is_green(), "{verified:?}");
}
