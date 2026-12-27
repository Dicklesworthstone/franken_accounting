//! One scoped key for each successful posting intent (plan §5.9, fa-nl7).
//!
//! Entry identity still enforces target uniqueness. These immutable claims
//! additionally reserve (book, principal, key), shared with atomic batches.
//! Migration chunks retain their declared run-scoped keys; run lifecycle
//! controls reserve the ordinary principal-scoped key. Period, time and normal-key
//! policy activation, chart installation, account lifecycle and roles, closing and FX routing,
//! dimension lifecycle, native subledger registration, lot policies and asset
//! schedules reserve the common key; their pre-protocol entries remain valid
//! retry anchors. Close-run lifecycle records reserve and authenticate their
//! keys atomically with their native effects. Recurring lifecycle, fiscal-year
//! creation, capability issuance and revocation reserve the key beside their
//! registered Entry identity;
//! their original legacy events remain valid read-only retry anchors. This
//! does not migrate historical capability keys into the monetary-key coverage.
//! Legal-hold placements and target-derived releases also reserve the common
//! key atomically; their original pre-claim entries remain retry anchors.
//! Statement issuance reserves its registered record key and authenticates
//! the original approval transcript alongside its immutable issuance body.
//! Production lifecycle records reserve their registered keys alongside
//! their Bates assignments; retries and views authenticate the original claims.
//! Restatement-case lifecycle records share that atomic reservation; retries
//! preserve the original approval transcript and outcome after later transitions.
//! Engagement lifecycle and filing records reserve their existing canonical
//! keys with their effects and authenticate their original claims on replay.
//! Scenario lifecycle records reserve their derived record keys atomically;
//! their immutable pre-claim records remain valid read-only retry anchors.
//! Draft lifecycle records use that same reservation, including ordered batch
//! and correction plans and the promotion control beside its monetary batch.
//! Canon rule proposals reserve their caller's key with their source and IR;
//! their original pre-claim controls remain read-only retry anchors.
//! Import runs reserve their caller's key with their documents and custody;
//! inline, external and bank intake share the same admission and claim.
//! Existing normal-key controls are checked before a posting takes their key.

pub mod document_claim;
mod keys;
mod rebuild;
mod refusal;
mod replay;
#[cfg(test)]
mod tests;
pub use rebuild::{
    OutcomeRebuild, OutcomeRebuildPreview, PreparedOutcomeRebuild, prepare_outcome_rebuild,
    publish_outcome_rebuild,
};
pub(crate) use refusal::verify_refusal_outcomes_at;
pub use refusal::{
    DurableRefusal, PostOutcome, post_recording_refusal, post_recording_refusal_with_crash,
    read_durable_refusal,
};
pub(crate) use replay::{
    VerifiedCoverageReplay, prepare_replay, recovered_coverage_bytes, replay_vid,
};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property};
use fa_model::{
    ApprovalRef, Entry, EntryClass, EntryPayload, EntryRef, Id128, Reader, Writer, domain_digest,
    intent_outcome_vid,
};
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, book_root, bytes, prop, scalar_bytes};

const CLAIM_MAGIC: &[u8; 17] = b"FA-ENTRY-OUTCOME\0";
const COVERAGE_MAGIC: &[u8; 20] = b"FA-OUTCOME-COVERAGE\0";
const VERSION: u16 = 1;

fn decode(error: fa_model::DecodeError) -> KernelError {
    KernelError::Corrupt(format!("intent outcome: {error}"))
}

pub(crate) fn covered_class(class: EntryClass) -> bool {
    class != EntryClass::MIGRATION && !class.is_control()
}

#[must_use]
pub fn coverage_vid(book: Id128) -> VId {
    let digest = domain_digest(b"fa:vid:intent-outcome-coverage:v1", &[&book.0]);
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(low))
}

pub(crate) fn entry_outcome_vid(proposal: &EntryPayload) -> VId {
    intent_outcome_vid(
        proposal.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    )
}

/// Bind the complete sealed semantic request, including ordered approvals.
/// Plan delivery/confirmation and the derived native certificate are not inputs.
fn request_digest(
    proposal: &EntryPayload,
    approvals: &[ApprovalRef],
) -> Result<[u8; 32], KernelError> {
    prepared_digest(&sealed_request(proposal, approvals)?)
}

fn prepared_digest(request: &Entry) -> Result<[u8; 32], KernelError> {
    let bytes = request.encode()?;
    Ok(domain_digest(b"fa:posting-request:v1", &[&bytes]))
}

fn sealed_request(
    proposal: &EntryPayload,
    approvals: &[ApprovalRef],
) -> Result<Entry, KernelError> {
    let request = crate::limit::request_form(proposal)?.unwrap_or_else(|| proposal.clone());
    Ok(request.seal(approvals.to_vec(), None)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntryClaim {
    book: Id128,
    principal: VId,
    request_digest: [u8; 32],
    entry: EntryRef,
    /// A recovered claim was published with the authenticated coverage root.
    /// An ordinary claim is born in precisely its Entry's commit.
    recovered_from: Option<CommitSeq>,
}

impl EntryClaim {
    fn new(
        entry: &Entry,
        vid: VId,
        recovered_from: Option<CommitSeq>,
    ) -> Result<Self, KernelError> {
        Ok(Self {
            book: entry.proposal.book_id,
            principal: entry.proposal.principal_ref,
            request_digest: request_digest(&entry.proposal, &entry.approvals)?,
            entry: entry.entry_ref(vid),
            recovered_from,
        })
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(CLAIM_MAGIC)
            .u16(VERSION)
            .u16(0)
            .fixed(&self.book.0)
            .u128(self.principal.0)
            .fixed(&self.request_digest);
        self.entry.encode(&mut w);
        w.opt(self.recovered_from.as_ref(), |w, seq| {
            w.u64(seq.0);
        });
        Ok(w.finish()?)
    }

    fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        if r.fixed::<17>("entry outcome magic").map_err(decode)? != *CLAIM_MAGIC
            || r.u16("entry outcome major").map_err(decode)? != VERSION
            || r.u16("entry outcome minor").map_err(decode)? != 0
        {
            return Err(KernelError::Corrupt("unsupported entry outcome".into()));
        }
        let value = Self {
            book: Id128(r.fixed("entry outcome book").map_err(decode)?),
            principal: VId(r.u128("entry outcome principal").map_err(decode)?),
            request_digest: r.fixed("entry outcome request").map_err(decode)?,
            entry: EntryRef::decode(&mut r).map_err(decode)?,
            recovered_from: r
                .opt("entry outcome recovery", |r| {
                    r.u64("recovery basis").map(CommitSeq)
                })
                .map_err(decode)?,
        };
        r.finish().map_err(decode)?;
        Ok(value)
    }
}

pub(crate) fn is_entry_claim(row: &VertexRow) -> bool {
    matches!(prop(row, property::FA_PAYLOAD), Some(CanonicalScalar::Bytes(v)) if v.as_slice().starts_with(CLAIM_MAGIC))
}

fn claim_of(row: &VertexRow) -> Result<EntryClaim, KernelError> {
    if row.labels.as_slice() != [label::INTENT_OUTCOME] || row.props.len() != 2 {
        return Err(KernelError::Corrupt(
            "entry outcome root has unexpected metadata".into(),
        ));
    }
    let claim = EntryClaim::decode(&bytes(row, property::FA_PAYLOAD, "entry outcome payload")?)?;
    if !matches!(prop(row, property::TARGET_REF), Some(CanonicalScalar::Bytes(value))
        if value.as_slice() == claim.entry.vid.0.to_le_bytes())
    {
        return Err(KernelError::Corrupt(
            "entry outcome target mirror differs from its payload".into(),
        ));
    }
    Ok(claim)
}

fn claim_properties(
    claim: &EntryClaim,
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, CanonicalScalar)>, KernelError> {
    Ok(vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("entry outcome", claim.canonical_bytes()?)?,
        ),
        (
            property::TARGET_REF,
            scalar_bytes(
                "entry outcome target",
                claim.entry.vid.0.to_le_bytes().to_vec(),
            )?,
        ),
    ])
}

pub(crate) fn key_conflict() -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        "this principal's idempotency key is already bound to a different intent",
        "plan §5.9 (one successful outcome per book, principal and key)",
        "retry the original intent, or use a new idempotency key for different content",
    )
}

fn needs_rebuild() -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        "this legacy book has no verified posting-key coverage; a new posting cannot safely reserve its key",
        "plan §5.9 (legacy outcomes require an authenticated complete rebuild)",
        "run `fa recover outcomes --dry-run`, then confirm the reviewed basis with `fa recover outcomes --yes --basis <seq>`",
    )
}

/// Recognize an immutable refusal before today's laws can replace it.
pub(crate) fn witness_refusal<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    req: &crate::post::PostRequest,
) -> Outcome<()> {
    let proposal = &req.proposal;
    if !covered_class(proposal.class) {
        return Ok(Ok(()));
    }
    let ovid = entry_outcome_vid(proposal);
    // A refusal may carry the entire original request, with no Entry
    // target mirror. Check its whole-book authority before fetching it.
    if txn.vertex_has_label(db, ovid, label::INTENT_OUTCOME)? == Some(true)
        && txn.vertex_scalar(db, ovid, property::TARGET_REF)?.is_none()
        && refusal::admit_refusal_publication(txn, db, book, proposal, &req.capability)?.is_ok()
        && let Some(row) = txn.vertex(db, ovid)?
        && refusal::is_refusal_claim(&row)
    {
        return refusal::match_existing_refusal(db, &row, book, req);
    }
    Ok(Ok(()))
}

/// Check the common point identity before any target-derived retry can return.
/// The caller has already admitted the complete request and target footprint.
pub(crate) fn witness_key<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    proposal: &EntryPayload,
    expected_entry: VId,
) -> Outcome<bool> {
    if !covered_class(proposal.class) {
        return Ok(Ok(false));
    }
    witness_named_key(
        txn,
        db,
        proposal.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        expected_entry,
    )
}

/// A dedicated control admits its named scope before observing this opaque
/// key. Its normal Entry identity remains the legacy retry anchor; a batch or
/// target-derived posting at the common key conflicts without payload reads.
pub fn witness_named_key<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: Id128,
    principal: VId,
    key: &[u8],
    expected_entry: VId,
) -> Outcome<bool> {
    let ovid = intent_outcome_vid(book, &principal.0.to_le_bytes(), key);
    match txn.vertex_has_label(db, ovid, label::INTENT_OUTCOME)? {
        None => return Ok(Ok(false)),
        Some(false) => return Ok(Err(key_conflict())),
        Some(true) => {}
    }
    // The metadata mirror contains only an Entry VID, never a request or
    // envelope digest. A claim for another identity (or a batch) conflicts
    // before its payload is observed. The caller has already checked reach
    // of an existing expected Entry when its capability is scoped.
    let target = txn.vertex_scalar(db, ovid, property::TARGET_REF)?;
    if !matches!(target, Some(CanonicalScalar::Bytes(value))
        if value.as_slice() == expected_entry.0.to_le_bytes())
        || txn.vertex_has_label(db, expected_entry, label::ENTRY)? != Some(true)
    {
        return Ok(Err(key_conflict()));
    }
    let row = txn
        .vertex(db, ovid)?
        .ok_or_else(|| KernelError::Corrupt("an outcome vanished during its point read".into()))?;
    if !is_entry_claim(&row) {
        return Ok(Err(key_conflict()));
    }
    let claim = claim_of(&row)?;
    if claim.book != book || claim.principal != principal || claim.entry.vid != expected_entry {
        return Ok(Err(key_conflict()));
    }
    Ok(Ok(true))
}

/// Resolve a dedicated normal-key control only after its authority has been
/// admitted. A key collision with another class is refused from metadata,
/// before observing that entry's payload. Fresh writes also respect the
/// authenticated legacy-key coverage.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn witness_control_record<V: Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    key: &[u8],
    expected_entry: VId,
    class: EntryClass,
) -> Outcome<Option<VertexRow>> {
    if let Err(refusal) = witness_named_key(txn, db, book.book_id, principal, key, expected_entry)?
    {
        return Ok(Err(refusal));
    }
    if let Some(is_entry) = txn.vertex_has_label(db, expected_entry, label::ENTRY)? {
        if !is_entry
            || txn.vertex_scalar(db, expected_entry, property::CLASS)?
                != Some(CanonicalScalar::Int(i64::from(class.0)))
        {
            return Ok(Err(key_conflict()));
        }
        let row = txn.vertex(db, expected_entry)?.ok_or_else(|| {
            KernelError::Corrupt("a control entry vanished during its point read".into())
        })?;
        if !crate::entry_storage::has_class_mirror(&row, class) {
            return Ok(Err(key_conflict()));
        }
        return Ok(Ok(Some(row)));
    }
    let outcome = intent_outcome_vid(book.book_id, &principal.0.to_le_bytes(), key);
    match require_unused_legacy_key(txn, db, book, outcome) {
        // Normal genesis coverage is authenticated from its durable snapshot,
        // even after checkpoint open. Only recovered legacy coverage needs
        // its retained source marker. Load that exact missing suffix once,
        // after admission, instead of replaying every book from genesis.
        Err(KernelError::Read(fgdb::ReadError::DeltaCursorRetired { asked, .. })) => {
            if let Err(error) = db.ensure_delta_window(&ctx.commit(), asked).await {
                return Ok(Err(Refusal::new(
                    code::REPLAY_UNSUPPORTED,
                    exit::FOUNDATION,
                    format!("the recovered intent-key coverage history is not readable: {error:?}"),
                    "plan §5.9 (fresh keys require authenticated recovered coverage)",
                    "restore the book's retained commit history, then retry the same intent",
                )));
            }
            require_unused_legacy_key(txn, db, book, outcome).map(|result| result.map(|()| None))
        }
        result => result.map(|result| result.map(|()| None)),
    }
}

/// A fresh target-derived writer also respects a pre-protocol normal-key
/// Entry (including a dedicated control entry). The lookup is metadata only.
pub(crate) fn require_fresh_key<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
    expected_entry: VId,
) -> Outcome<()> {
    if !covered_class(proposal.class) {
        return Ok(Ok(()));
    }
    match witness_named_key(
        txn,
        db,
        proposal.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        expected_entry,
    )? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(true) => return Ok(Err(key_conflict())),
        Ok(false) => {}
    }
    let key_vid = fa_model::entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    if key_vid != expected_entry && txn.vertex_has_label(db, key_vid, label::ENTRY)?.is_some() {
        return Ok(Err(key_conflict()));
    }
    require_unused_legacy_key(txn, db, book, entry_outcome_vid(proposal))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Coverage {
    book: Id128,
    basis: CommitSeq,
    source_marker: [u8; 32],
    operator: VId,
    epoch: u64,
    entries: u64,
    claims_digest: [u8; 32],
    keys_digest: [u8; 32],
    authentication: [u8; 32],
}

impl Coverage {
    fn genesis(book: Id128) -> Self {
        Self {
            book,
            basis: CommitSeq(0),
            source_marker: [0; 32],
            operator: VId(0),
            epoch: 0,
            entries: 0,
            claims_digest: domain_digest(b"fa:outcome-claims:v1", &[&[]]),
            keys_digest: keys::empty_digest(),
            authentication: [0; 32],
        }
    }

    fn authentication_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(COVERAGE_MAGIC)
            .u16(VERSION)
            .u16(0)
            .fixed(&self.book.0)
            .u64(self.basis.0)
            .fixed(&self.source_marker)
            .u128(self.operator.0)
            .u64(self.epoch)
            .u64(self.entries)
            .fixed(&self.claims_digest)
            .fixed(&self.keys_digest);
        Ok(w.finish()?)
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut encoded = self.authentication_bytes()?;
        encoded.extend_from_slice(&self.authentication);
        Ok(encoded)
    }

    fn authenticate(&self, book: &BookContext) -> Result<[u8; 32], KernelError> {
        let key =
            fgdb_crypto::derive_key("fa:outcome-coverage-authentication:v1", &book.seal_key.0);
        Ok(fgdb_crypto::keyed_hash(&key, &self.authentication_bytes()?).0)
    }

    fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        if r.fixed::<20>("outcome coverage magic").map_err(decode)? != *COVERAGE_MAGIC
            || r.u16("coverage major").map_err(decode)? != VERSION
            || r.u16("coverage minor").map_err(decode)? != 0
        {
            return Err(KernelError::Corrupt("unsupported outcome coverage".into()));
        }
        let value = Self {
            book: Id128(r.fixed("coverage book").map_err(decode)?),
            basis: CommitSeq(r.u64("coverage basis").map_err(decode)?),
            source_marker: r.fixed("coverage source marker").map_err(decode)?,
            operator: VId(r.u128("coverage operator").map_err(decode)?),
            epoch: r.u64("coverage epoch").map_err(decode)?,
            entries: r.u64("coverage entries").map_err(decode)?,
            claims_digest: r.fixed("coverage claims").map_err(decode)?,
            keys_digest: r.fixed("coverage keys").map_err(decode)?,
            authentication: r.fixed("coverage authentication").map_err(decode)?,
        };
        r.finish().map_err(decode)?;
        Ok(value)
    }
}

/// Whether `row` is still its immutable creation record. Native
/// `created_at` starts the current content version, not necessarily the
/// vertex's lifetime. The preceding snapshot detects even an exact
/// restoration after a rewrite; both checks are historical point reads.
pub(crate) fn original<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
) -> Result<bool, KernelError> {
    let Some(before) = row.created_at.0.checked_sub(1).map(CommitSeq) else {
        return Ok(false);
    };
    Ok(db.vertex_at(row.vid, before)?.is_none()
        && db.vertex_at(row.vid, row.created_at)?.as_ref() == Some(row))
}

/// The substrate's authenticated marker chains the complete source prefix.
/// This is an indexed point lookup, never a semantic journal scan. The async
/// posting/recovery facades admit authority before hydrating native history.
fn marker_at<V: Vfs + Clone>(db: &Database<V>, at: CommitSeq) -> Result<[u8; 32], KernelError> {
    let before =
        at.0.checked_sub(1).map(CommitSeq).ok_or_else(|| {
            KernelError::Corrupt("outcome coverage has no source publication".into())
        })?;
    // Preserve the native retired-window error for synchronous callers that
    // have not materialized history, rather than misreporting corruption.
    let _ = db.delta_since(before)?;
    db.delta_index()?
        .get(at)
        .map(|batch| batch.commit_marker_identity().marker_oid.0)
        .ok_or_else(|| KernelError::Corrupt("the native outcome-coverage basis is missing".into()))
}

/// Empty coverage is valid only for the real Book creation frame, before
/// any journal entry can exist. This examines one indexed, native-bounded
/// genesis frame's metadata; its cost does not grow with journal history.
fn empty_genesis<V: Vfs + Clone>(db: &Database<V>, row: &VertexRow) -> Result<bool, KernelError> {
    use fa_model::symbols::relation;
    use fgdb_delta_types::DeltaRow;

    let before = row
        .created_at
        .0
        .checked_sub(1)
        .map(CommitSeq)
        .ok_or_else(|| KernelError::Corrupt("genesis coverage has sequence zero".into()))?;
    // Birth ordinals are database-wide and the book root must be the first
    // birth: its frame is the database's first commit, and no birth in that
    // frame precedes it (fgdb numbers births from one, not zero).
    if before != CommitSeq(0) {
        return Ok(false);
    }
    // A checkpoint-opened database (every reopened on-disk book) retains no
    // delta batch before its frontier, so the frame may be unloaded. Then
    // the snapshot at the genesis sequence is exactly what the first commit
    // created, and is checked instead.
    let Some(batch) = db.delta_index()?.get(row.created_at) else {
        return genesis_snapshot(db, row);
    };
    let mut found_book = false;
    let mut found_coverage = false;
    let mut book_ordinal = None;
    let mut first_ordinal = u64::MAX;
    for coordinate in batch.coordinate_entries() {
        if coordinate.relation != relation::IN_BOOK && coordinate.relation != relation::REPRESENTS {
            return Ok(false);
        }
        for delta in &coordinate.rows {
            match delta {
                DeltaRow::CreateVertex {
                    vid,
                    labels,
                    birth_ordinal,
                    valid_time,
                    ..
                } if valid_time.is_none() => {
                    first_ordinal = first_ordinal.min(*birth_ordinal);
                    if *vid == book_root() {
                        if labels.as_slice() != [label::BOOK] || found_book {
                            return Ok(false);
                        }
                        found_book = true;
                        book_ordinal = Some(*birth_ordinal);
                    } else if *vid == row.vid {
                        if labels.as_slice() != [label::INTENT_OUTCOME] || found_coverage {
                            return Ok(false);
                        }
                        found_coverage = true;
                    } else if ![
                        label::UNIT,
                        label::LEGAL_ENTITY,
                        label::DIMENSION,
                        label::DIMENSION_VALUE,
                    ]
                    .iter()
                    .any(|allowed| labels.as_slice() == [*allowed])
                    {
                        return Ok(false);
                    }
                }
                DeltaRow::CreateEdge {
                    canonical_key,
                    valid_time,
                    props,
                    birth_ordinal,
                    ..
                } if canonical_key.is_none() && valid_time.is_none() && props.is_empty() => {
                    first_ordinal = first_ordinal.min(*birth_ordinal);
                }
                _ => return Ok(false),
            }
        }
    }
    Ok(found_book && found_coverage && book_ordinal == Some(first_ordinal))
}

/// [`empty_genesis`] over the snapshot at the genesis sequence, for a frame
/// the delta window no longer holds: every vertex visible there was born in
/// the first commit, the book root first, and each is the book root, the
/// coverage root or a whitelisted genesis row; every edge is a plain
/// IN_BOOK or REPRESENTS edge. This scans the genesis snapshot once.
fn genesis_snapshot<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
) -> Result<bool, KernelError> {
    use fa_model::symbols::relation;

    let at = row.created_at;
    let mut found_book = false;
    let mut found_coverage = false;
    let mut book_ordinal = None;
    let mut first_ordinal = u64::MAX;
    for vertex in crate::op_witness::vertices_at(db, at)? {
        if vertex.created_at != at {
            return Ok(false);
        }
        first_ordinal = first_ordinal.min(vertex.birth_ordinal);
        if vertex.vid == book_root() {
            if vertex.labels.as_slice() != [label::BOOK] || found_book {
                return Ok(false);
            }
            found_book = true;
            book_ordinal = Some(vertex.birth_ordinal);
        } else if vertex.vid == row.vid {
            if vertex.labels.as_slice() != [label::INTENT_OUTCOME] || found_coverage {
                return Ok(false);
            }
            found_coverage = true;
        } else if ![
            label::UNIT,
            label::LEGAL_ENTITY,
            label::DIMENSION,
            label::DIMENSION_VALUE,
        ]
        .iter()
        .any(|allowed| vertex.labels.as_slice() == [*allowed])
        {
            return Ok(false);
        }
    }
    for edge in crate::op_witness::edges_at(db, at)? {
        if edge.entry.created_at != at
            || (edge.entry.relation != relation::IN_BOOK
                && edge.entry.relation != relation::REPRESENTS)
            || !edge.props.is_empty()
        {
            return Ok(false);
        }
    }
    Ok(found_book && found_coverage && book_ordinal == Some(first_ordinal))
}

fn coverage_of<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
) -> Result<Coverage, KernelError> {
    if row.vid != coverage_vid(book.book_id)
        || row.labels.as_slice() != [label::INTENT_OUTCOME]
        || row.props.len() != 1
        || !original(db, row)?
    {
        return Err(KernelError::Corrupt(
            "outcome coverage is not its immutable original root".into(),
        ));
    }
    let value = Coverage::decode(&bytes(row, property::FA_PAYLOAD, "outcome coverage")?)?;
    let valid = if value.basis == CommitSeq(0) {
        value == Coverage::genesis(book.book_id)
            && db.vertex_at(book_root(), row.created_at)?.is_some_and(|root|
                root.labels.contains(&label::BOOK)
                && root.created_at == row.created_at
                && matches!(prop(&root, property::BOOK_ID), Some(CanonicalScalar::Bytes(id)) if id.as_slice() == book.book_id.0))
            && db.vertex_at(book_root(), CommitSeq(row.created_at.0 - 1))?.is_none()
            && empty_genesis(db, row)?
    } else {
        value.book == book.book_id
            && value.basis.0.checked_add(1) == Some(row.created_at.0)
            && value.authenticate(book)? == value.authentication
            && (marker_at(db, value.basis)? == value.source_marker
                || replay::verify_replay(db, book, row, &value)?)
    };
    if !valid {
        return Err(KernelError::Corrupt(
            "outcome coverage does not authenticate this book's source prefix".into(),
        ));
    }
    Ok(value)
}

pub(crate) fn stage_genesis(batch: &mut WriteBatch, book: Id128) -> Result<(), KernelError> {
    stage_coverage(batch, &Coverage::genesis(book))
}

fn stage_coverage(batch: &mut WriteBatch, coverage: &Coverage) -> Result<(), KernelError> {
    batch.create_vertex(
        coverage_vid(coverage.book),
        vec![label::INTENT_OUTCOME],
        vec![(
            property::FA_PAYLOAD,
            scalar_bytes("outcome coverage", coverage.canonical_bytes()?)?,
        )],
    );
    Ok(())
}

pub fn require_unused_legacy_key<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    key: VId,
) -> Outcome<()> {
    let Some(row) = txn.vertex(db, coverage_vid(book.book_id))? else {
        return Ok(Err(needs_rebuild()));
    };
    let coverage = coverage_of(db, book, &row)?;
    if keys::contains(Some(txn), db, &coverage, row.created_at, key)? {
        return Ok(Err(key_conflict()));
    }
    Ok(Ok(()))
}

/// Stage the outcome claim a covered posting writes beside `entry` at `vid`,
/// in the same commit; `None` for a class outside the outcome protocol. A
/// substrate-level append of a historical entry (a fixture reproducing an
/// older CLI's canonical bytes) stages it so the covered book can verify it.
pub fn stage_entry(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<Option<[u8; 32]>, KernelError> {
    if !covered_class(entry.proposal.class) {
        return Ok(None);
    }
    stage_claim(batch, entry, vid).map(Some)
}

/// These controls retain their normal-key Entry identity, including
/// old immutable entries that predate these common-key claims. Do not broaden
/// `covered_class`: historical coverage authenticates monetary posting keys,
/// and an old control's absence of a claim must not invalidate its exact retry.
/// Registered reason discriminator on a PolicyControl LifecycleTransition.
/// Its object identity binds the canonical definition; its single proof binds
/// the chart reviewed by the higher-layer statement activation operation.
pub const STATEMENT_ACTIVATION_REASON: u16 = 0x5354;

/// The precisely registered statement-definition control shape. Admission and
/// semantic lint remain the facade's responsibility; this only identifies a
/// dedicated writer allowed to reserve the common successful-intent key.
#[must_use]
pub fn is_statement_activation(entry: &Entry) -> bool {
    let proposal = &entry.proposal;
    let fa_model::EntryOrigin::Control {
        control_kind: fa_model::ControlKind::POLICY_ACTIVATION,
        spec_body_digest,
    } = &proposal.origin
    else {
        return false;
    };
    proposal.class == EntryClass::POLICY_CONTROL
        && matches!(&proposal.control,
            Some(fa_model::ControlPayload::LifecycleTransition {
                object_ref, from: 0, to: 1, proof_refs, reason_code,
            }) if *reason_code == STATEMENT_ACTIVATION_REASON
                && matches!(proof_refs.as_slice(), [fa_model::TypedRef::Object(_)])
                && *object_ref == fa_model::statement_definition_vid(proposal.book_id, spec_body_digest))
}

/// The registered cash classification activation shape. The dedicated facade
/// separately enforces authority, chart membership and independent approvals.
#[must_use]
pub fn is_cash_flow_policy_activation(entry: &Entry) -> bool {
    entry.plan_certificate.is_none()
        && fa_model::cash_flow_policy::is_activation_entry(&entry.proposal)
}

/// The dedicated rule writer activates exactly one immutable rule version.
/// Other lifecycle transitions must not acquire its legacy retry exception.
#[must_use]
pub fn is_rule_activation(entry: &Entry) -> bool {
    matches!(
        rule_version_transition(entry),
        Some((_, 0, crate::rule::ACTIVATED))
    )
}

/// The dedicated rule writer takes exactly one immutable rule version out of
/// force (bead fa-r8zg.37).
#[must_use]
pub fn is_rule_withdrawal(entry: &Entry) -> bool {
    matches!(
        rule_version_transition(entry),
        Some((_, crate::rule::ACTIVATED, crate::rule::WITHDRAWN))
    )
}

/// The version a registered rule-version control moves and its `(from, to)`
/// states, or `None` for any other entry. The body digest of an open-ended
/// activation that displaces nothing is the version itself. Every other form
/// binds more than the version in that digest, so it cites the version as its
/// single proof; in every form the transition's object is that version's
/// vertex in this book.
pub(crate) fn rule_version_transition(entry: &Entry) -> Option<([u8; 32], u8, u8)> {
    use crate::rule::{ACTIVATED, WITHDRAWN};
    let proposal = &entry.proposal;
    let fa_model::EntryOrigin::Control {
        control_kind: fa_model::ControlKind::RULE_ACTIVATION,
        spec_body_digest,
    } = &proposal.origin
    else {
        return None;
    };
    let Some(fa_model::ControlPayload::LifecycleTransition {
        object_ref,
        from,
        to,
        proof_refs,
        reason_code: 0,
    }) = &proposal.control
    else {
        return None;
    };
    let version = match (*from, *to, proof_refs.as_slice()) {
        (0, ACTIVATED, []) => spec_body_digest,
        (0, ACTIVATED, [fa_model::TypedRef::Object(version)])
        | (ACTIVATED, WITHDRAWN, [fa_model::TypedRef::Object(version)])
            if version.0 != *spec_body_digest =>
        {
            &version.0
        }
        _ => return None,
    };
    (proposal.class == EntryClass::POLICY_CONTROL
        && entry.plan_certificate.is_none()
        && *object_ref == fa_model::rule_version_vid(proposal.book_id, version))
    .then_some((*version, *from, *to))
}

fn normal_key_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    let admitted = matches!(
        proposal.class,
        EntryClass::PERIOD_CONTROL | EntryClass::TIME_CONTROL
    ) || (proposal.class == EntryClass::POLICY_CONTROL
        && matches!(
            &proposal.control,
            Some(fa_model::ControlPayload::PolicyActivation { .. })
        ))
        || (proposal.class == EntryClass::SCHEMA_CONTROL
            && matches!(
                &proposal.control,
                Some(fa_model::ControlPayload::SchemaChange {
                    kind:
                        2..=12
                        | 14..=23
                        | 25..=26
                        | 28
                        | fa_model::SCHEMA_CHANGE_UNIT_REGISTER
                        | crate::limit::SCHEMA_CHANGE_ACCOUNT_LIMIT
                        | crate::rule::SCHEMA_CHANGE_RULE_NO_ENTRY
                        | crate::chart::SCHEMA_CHANGE_ACCOUNT_SIDE,
                    ..
                })
            ));
    let migration = proposal.class == EntryClass::MIGRATION_CONTROL
        && proposal.branch_id == Id128::TRUNK
        && proposal.effective_period.is_none()
        && entry.plan_certificate.is_none()
        && matches!(
            proposal.origin,
            fa_model::EntryOrigin::Control {
                control_kind: fa_model::ControlKind::MIGRATION_RUN,
                ..
            }
        )
        && matches!(
            proposal.control,
            Some(fa_model::ControlPayload::MigrationControl {
                kind: crate::migration::kind::OPEN
                    | crate::migration::kind::FINALIZE
                    | crate::migration::kind::ABANDON
                    | crate::migration::kind::BIND_SOURCE,
                ..
            })
        );
    (admitted
        || migration
        || crate::chart::is_installation_control(entry)
        || is_statement_activation(entry)
        || is_cash_flow_policy_activation(entry)
        || is_rule_activation(entry)
        || is_rule_withdrawal(entry)
        || crate::issuance::is_issuance_control(entry, vid)
        || crate::production::is_lifecycle_control(entry, vid)
        || crate::case::is_lifecycle_control(entry, vid)
        || crate::scenario::is_lifecycle_control(entry, vid)
        || crate::draft::is_lifecycle_control(entry, vid)
        || crate::import::is_import_control(entry, vid)
        || crate::engagement::is_lifecycle_control(entry, vid))
        && vid
            == fa_model::entry_vid(
                proposal.book_id,
                &proposal.principal_ref.0.to_le_bytes(),
                &proposal.idempotency_key,
            )
}

/// Stage only an admitted normal-key control. In particular, a target-derived
/// capability event cannot use the legacy normal-identity retry exception.
pub fn stage_control(batch: &mut WriteBatch, entry: &Entry, vid: VId) -> Result<(), KernelError> {
    if !normal_key_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "control outcome claim requires an admitted normal-key control entry".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// A bounded aggregate control includes its atomic key claim in the same
/// native template budget as its other effects. Count the actual canonical
/// properties rather than a separate estimate of the outcome format.
pub(crate) fn stage_control_tracked(
    batch: &mut WriteBatch,
    tracker: &mut crate::batch::TemplateByteTracker,
    relation: fgdb_delta_types::RelationId,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !normal_key_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "control outcome claim requires an admitted normal-key control entry".into(),
        ));
    }
    let properties = claim_properties(&EntryClaim::new(entry, vid, None)?)?;
    let outcome = entry_outcome_vid(&entry.proposal);
    tracker.create_vertex(relation, outcome, 1, &properties);
    batch.create_vertex(outcome, vec![label::INTENT_OUTCOME], properties);
    Ok(())
}

/// A fiscal-year birth has one target across creators, but reserves the
/// creator's ordinary scoped year key. The dedicated writer also validates
/// every birth against the immutable BookSpec before publishing or retrying.
fn period_creation_control(entry: &Entry, book: &BookContext, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.book_id != book.book_id
        || proposal.class != EntryClass::SCHEMA_CONTROL
        || proposal.branch_id != Id128::TRUNK
        || proposal.effective_date != fa_time::DateDay(0)
        || proposal.effective_period.is_some()
        || proposal.document_date.is_some()
        || proposal.session_ref.is_some()
        || !proposal.legs.is_empty()
        || !proposal.unit_totals.is_empty()
        || proposal.base_totals.is_some()
        || !proposal.evidence.is_empty()
        || !proposal.supersession.is_empty()
        || proposal.pending.is_some()
        || !proposal.external_ids.is_empty()
        || !proposal.extensions.is_empty()
        || !proposal.tags.is_empty()
        || !entry.approvals.is_empty()
        || entry.plan_certificate.is_some()
    {
        return false;
    }
    let Some(fa_model::ControlPayload::SchemaChange {
        kind: crate::period_creation::SCHEMA_CHANGE_CREATE_PERIODS,
        canonical_bytes,
    }) = &proposal.control
    else {
        return false;
    };
    let Ok(creation) = crate::period_creation::PeriodCreation::decode(canonical_bytes) else {
        return false;
    };
    creation.calendar == book.calendar.id
        && proposal.idempotency_key == creation.fiscal_year.to_le_bytes()
        && vid == crate::period_creation::creation_vid(book, creation.fiscal_year)
        && matches!(
            &proposal.origin,
            fa_model::EntryOrigin::Control {
                control_kind: fa_model::ControlKind::PERIOD_CREATION,
                spec_body_digest,
            } if *spec_body_digest == domain_digest(
                crate::period_creation::DOMAIN,
                &[canonical_bytes],
            )
        )
}

/// Publish a fiscal-year birth's successful key beside its declaration and
/// projections. The target identity and the existing year key stay unchanged.
pub(crate) fn stage_period_creation_control(
    batch: &mut WriteBatch,
    book: &BookContext,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !period_creation_control(entry, book, vid) {
        return Err(KernelError::Corrupt(
            "period creation outcome requires its registered target-derived control".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// An original claim-free declaration remains a legacy retry anchor. A
/// deleted or replaced modern claim never acquires that historical exception.
pub(crate) fn verify_period_creation_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    if !period_creation_control(entry, book, row.vid) {
        return Ok(false);
    }
    verify_control_claim(db, row, entry)
}

/// Capability events reserve a scoped key beside their unique target.
fn capability_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.class != EntryClass::POLICY_CONTROL
        || proposal.branch_id != Id128::TRUNK
        || entry.plan_certificate.is_some()
    {
        return false;
    }
    let Some(fa_model::ControlPayload::CapabilityEvent {
        commitment,
        kind,
        caveats_digest,
    }) = &proposal.control
    else {
        return false;
    };
    let fa_model::EntryOrigin::Control {
        control_kind,
        spec_body_digest,
    } = &proposal.origin
    else {
        return false;
    };
    match *kind {
        crate::policy::CAPABILITY_EVENT_ISSUE => {
            *control_kind == fa_model::ControlKind::CAPABILITY_ISSUANCE
                && *spec_body_digest != [0; 32]
                && entry
                    .approvals
                    .iter()
                    .all(|a| a.approved_digest == entry.proposal_digest)
                && vid == crate::policy::issuance_vid(proposal.book_id, commitment)
        }
        crate::policy::CAPABILITY_EVENT_REVOKE => {
            *control_kind == fa_model::ControlKind::CAPABILITY_REVOCATION
                && spec_body_digest == commitment
                && *caveats_digest == [0; 32]
                && proposal.extensions.is_empty()
                && entry.approvals.is_empty()
                && vid == crate::policy::revocation_vid(proposal.book_id, commitment)
        }
        _ => false,
    }
}

/// Called only by the dedicated capability writer after admitting the
/// complete control. The successful key and target publish in one transaction.
pub(crate) fn stage_capability_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !capability_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "capability outcome claim requires its registered target-derived control".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

fn stage_claim(batch: &mut WriteBatch, entry: &Entry, vid: VId) -> Result<[u8; 32], KernelError> {
    let claim = EntryClaim::new(entry, vid, None)?;
    let encoded = claim.canonical_bytes()?;
    let digest = domain_digest(b"fa:entry-outcome:v1", &[&encoded]);
    batch.create_vertex(
        entry_outcome_vid(&entry.proposal),
        vec![label::INTENT_OUTCOME],
        claim_properties(&claim)?,
    );
    Ok(digest)
}

/// A legacy normal-key control is its own immutable key reservation. When a
/// common claim exists, it must be the original claim published with that
/// exact entry; neither an unrelated batch nor a copied claim can supply it.
pub fn verify_control_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_control_recorded_at(db, row, entry, db.frontier()?)
}

/// Authenticate a normal-key control and its atomic claim at one historical
/// prefix. Later claim changes cannot rewrite the original recorded fact.
pub(crate) fn verify_control_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !normal_key_control(entry, row.vid) {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

/// A hold placement uses its normal key identity; a release uses the held
/// target's unique release identity. Both reserve the same successful-intent
/// namespace only after the dedicated writer admits their complete controls.
pub(crate) fn stage_hold_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !crate::legal_hold::is_hold_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "legal-hold outcome claim requires its registered control and identity".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// A hold retry authenticates both its original control and its atomic key
/// claim. An authentic legacy control may have no claim at its birth; a
/// deleted or rewritten modern claim cannot acquire that legacy exception.
pub(crate) fn verify_hold_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    if !crate::legal_hold::is_hold_control(entry, row.vid) {
        return Ok(false);
    }
    verify_control_claim(db, row, entry)
}

/// Reserve a close-run lifecycle's successful key in its native transaction.
/// Count the exact claim bytes in the enclosing promotion/transition budget.
pub(crate) fn stage_close_control(
    batch: &mut WriteBatch,
    tracker: &mut crate::batch::TemplateByteTracker,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !crate::close_run::is_lifecycle_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "close outcome claim requires its registered lifecycle control".into(),
        ));
    }
    let outcome = entry_outcome_vid(&entry.proposal);
    let props = claim_properties(&EntryClaim::new(entry, vid, None)?)?;
    tracker.create_vertex(fa_model::symbols::relation::IN_CASE, outcome, 1, &props);
    batch.create_vertex(outcome, vec![label::INTENT_OUTCOME], props);
    Ok(())
}

/// Claim-free historical close controls remain valid at their original
/// publication; a deleted or rewritten modern claim is never a legacy event.
pub(crate) fn verify_close_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    if !crate::close_run::is_lifecycle_control(entry, row.vid) {
        return Ok(false);
    }
    verify_control_claim(db, row, entry)
}

/// Reserve a recurring lifecycle's successful key beside its canonical
/// creation or cancellation. The dedicated writer admits both its authority
/// and target before staging this claim.
pub(crate) fn stage_recurring_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !crate::recurring::is_lifecycle_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "recurring outcome claim requires its registered lifecycle control".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Historical claim-free recurring controls remain valid only at their
/// immutable original publication. A missing or rewritten modern claim is
/// never interpreted as a legacy control.
pub(crate) fn verify_recurring_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_recurring_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_recurring_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !crate::recurring::is_lifecycle_control(entry, row.vid) {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

/// Check the atomic claim after authenticating a capability event's target.
pub(crate) fn verify_capability_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_capability_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_capability_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !capability_control(entry, row.vid) {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

/// A principal-key lifecycle record at its target-derived identity: a
/// trunk PolicyControl minted by `principal_key`, with its key ID as the
/// origin digest and a distinct slot for publication and retirement.
fn principal_key_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.branch_id != Id128::TRUNK
        || !entry.approvals.is_empty()
        || entry.plan_certificate.is_some()
        || !proposal.extensions.is_empty()
    {
        return false;
    }
    let (book, principal, key_id, expected_vid) =
        if let Some(key) = crate::principal_key::key_of(proposal) {
            (
                key.book_id,
                key.principal,
                key.key_id(),
                crate::principal_key::principal_key_vid(key.book_id, key.principal, key.generation),
            )
        } else if let Some(retirement) = crate::principal_key::retirement_of(proposal) {
            (
                retirement.book_id,
                retirement.principal,
                retirement.key_id,
                crate::principal_key::principal_key_retirement_vid(
                    retirement.book_id,
                    retirement.principal,
                    retirement.generation,
                ),
            )
        } else {
            return false;
        };
    matches!(
        &proposal.origin,
        fa_model::EntryOrigin::Control {
            control_kind,
            spec_body_digest,
        } if *control_kind == fa_model::ControlKind::PRINCIPAL_KEY
            && *spec_body_digest == key_id
    ) && book == proposal.book_id
        && principal == proposal.principal_ref
        && vid == expected_vid
}

/// Called only by the principal-key writer after admitting the complete
/// generation. The key and its target publish in one transaction.
pub(crate) fn stage_principal_key_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !principal_key_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "principal-key outcome claim requires its registered target-derived control".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Check the atomic claim after authenticating a principal-key target.
pub(crate) fn verify_principal_key_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_principal_key_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_principal_key_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !principal_key_control(entry, row.vid) {
        return Ok(false);
    }
    // Retirement has no legacy form. Its outcome must be present and
    // authenticated as part of the same publication as the control.
    if crate::principal_key::retirement_of(&entry.proposal).is_some()
        && db
            .vertex_at(entry_outcome_vid(&entry.proposal), at)?
            .is_none()
    {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

fn principal_record_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.branch_id != Id128::TRUNK
        || !entry.approvals.is_empty()
        || entry.plan_certificate.is_some()
        || !proposal.extensions.is_empty()
    {
        return false;
    }
    let Some(record) = crate::principal::record_of(proposal) else {
        return false;
    };
    let Ok(expected_digest) = record.record_digest() else {
        return false;
    };
    let expected_vid = crate::principal::principal_generation_vid(
        record.book_id,
        record.principal,
        record.generation,
    );
    matches!(
        &proposal.origin,
        fa_model::EntryOrigin::Control {
            control_kind,
            spec_body_digest,
        } if *control_kind == fa_model::ControlKind::POLICY_ACTIVATION
            && *spec_body_digest == expected_digest
    ) && record.book_id == proposal.book_id
        && vid == expected_vid
}

/// Called only by the principal-record writer after admitting a validated
/// generation. The control entry, Principal vertex, and outcome publish atomically.
pub(crate) fn stage_principal_record_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !principal_record_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "principal-record outcome claim requires its registered target-derived control".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Check the atomic claim after authenticating a journaled Principal control.
pub(crate) fn verify_principal_record_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_principal_record_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_principal_record_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !principal_record_control(entry, row.vid) {
        return Ok(false);
    }
    if db
        .vertex_at(entry_outcome_vid(&entry.proposal), at)?
        .is_none()
    {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

fn external_evidence_policy_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.branch_id != Id128::TRUNK
        || entry.approvals.len() < 2
        || entry.plan_certificate.is_some()
        || !proposal.extensions.is_empty()
    {
        return false;
    }
    let Some(record) = crate::external_evidence_policy::record_of(proposal) else {
        return false;
    };
    let Ok(expected_digest) = record.policy_digest() else {
        return false;
    };
    let expected_vid = crate::external_evidence_policy::external_evidence_policy_slot_vid(
        record.book_id,
        record.generation,
    );
    matches!(
        &proposal.origin,
        fa_model::EntryOrigin::Control {
            control_kind,
            spec_body_digest,
        } if *control_kind == fa_model::ControlKind::POLICY_ACTIVATION
            && *spec_body_digest == expected_digest
    ) && record.book_id == proposal.book_id
        && vid == expected_vid
}

/// Called only by `external_evidence_policy` after admitting dual control,
/// `accepted_by` participation, authority custody, and chain continuity.
pub(crate) fn stage_external_evidence_policy_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !external_evidence_policy_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "external-evidence-policy outcome claim requires its registered target-derived dual-control entry".into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Check the atomic claim after authenticating an external-evidence-policy control.
pub(crate) fn verify_external_evidence_policy_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_external_evidence_policy_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_external_evidence_policy_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !external_evidence_policy_control(entry, row.vid) {
        return Ok(false);
    }
    if db
        .vertex_at(entry_outcome_vid(&entry.proposal), at)?
        .is_none()
    {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

fn witness_policy_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if proposal.branch_id != Id128::TRUNK
        || entry.approvals.len() < 2
        || entry.plan_certificate.is_some()
        || !proposal.extensions.is_empty()
    {
        return false;
    }
    let Some(record) = crate::witness_policy::record_of(proposal) else {
        return false;
    };
    let Ok(expected_digest) = record.policy_digest() else {
        return false;
    };
    let expected_vid =
        crate::witness_policy::witness_policy_slot_vid(record.book_id, record.generation);
    matches!(
        &proposal.origin,
        fa_model::EntryOrigin::Control {
            control_kind,
            spec_body_digest,
        } if *control_kind == fa_model::ControlKind::POLICY_ACTIVATION
            && *spec_body_digest == expected_digest
    ) && record.book_id == proposal.book_id
        && vid == expected_vid
}

/// Called only by `witness_policy` after admitting dual Human control, valid
/// Ed25519 trust anchors, publisher disjointness, and chain continuity.
pub(crate) fn stage_witness_policy_control(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if !witness_policy_control(entry, vid) {
        return Err(KernelError::Corrupt(
            "witness-policy outcome claim requires its registered target-derived dual-control entry"
                .into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Check the atomic claim after authenticating a witness-policy control.
pub(crate) fn verify_witness_policy_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_witness_policy_recorded_at(db, row, entry, db.frontier()?)
}

pub(crate) fn verify_witness_policy_recorded_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if !witness_policy_control(entry, row.vid) {
        return Ok(false);
    }
    if db
        .vertex_at(entry_outcome_vid(&entry.proposal), at)?
        .is_none()
    {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

/// Called only by `bank::self_confirmation` after admitting the one Human
/// who changes the setting and reading the whole chain.
pub(crate) fn stage_bank_self_confirmation(
    batch: &mut WriteBatch,
    entry: &Entry,
    vid: VId,
) -> Result<(), KernelError> {
    if crate::bank::self_confirmation_setting_of(entry, vid).is_none() {
        return Err(KernelError::Corrupt(
            "bank self-confirmation outcome claim requires its registered control at its slot"
                .into(),
        ));
    }
    stage_claim(batch, entry, vid).map(|_| ())
}

/// Check the atomic claim after authenticating a self-confirmation setting.
pub(crate) fn verify_bank_self_confirmation_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if crate::bank::self_confirmation_setting_of(entry, row.vid).is_none()
        || db
            .vertex_at(entry_outcome_vid(&entry.proposal), at)?
            .is_none()
    {
        return Ok(false);
    }
    verify_control_claim_at(db, row, entry, at)
}

fn verify_control_claim<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    verify_control_claim_at(db, row, entry, db.frontier()?)
}

fn verify_control_claim_at<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    if row.created_at > at
        || row.retired_at.is_some_and(|retired| retired <= at)
        || !original(db, row)?
    {
        return Ok(false);
    }
    let outcome = entry_outcome_vid(&entry.proposal);
    let Some(claim_row) = db.vertex_at(outcome, at)? else {
        // A deleted modern claim is not a legacy control. The authentic
        // publication must itself predate the common-key claim protocol.
        return Ok(db.vertex_at(outcome, row.created_at)?.is_none());
    };
    // A later version cannot authenticate a retry or its source control.
    // Refuse that version before interpreting its potentially damaged bytes.
    if claim_row.created_at != row.created_at || !original(db, &claim_row)? {
        return Ok(false);
    }
    Ok(is_entry_claim(&claim_row)
        && claim_of(&claim_row)? == EntryClaim::new(entry, row.vid, None)?)
}

/// A concurrent newly published winner must have its original atomic claim.
/// Legacy recovery cannot win this path: fresh posts require coverage before
/// preparation, and recovery creates that immutable marker exactly once.
pub(crate) fn verify_atomic_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    if !covered_class(entry.proposal.class) {
        return Ok(true);
    }
    let Some(claim_row) = db.vertex(entry_outcome_vid(&entry.proposal))? else {
        return Ok(false);
    };
    if !is_entry_claim(&claim_row) {
        return Ok(false);
    }
    Ok(
        claim_of(&claim_row)? == EntryClaim::new(entry, row.vid, None)?
            && original(db, &claim_row)?
            && claim_row.created_at == row.created_at,
    )
}

/// Called only after current authority, metadata scope and original Entry
/// validation. A legacy exact retry remains readable without publishing an
/// upgrade. A covered book cannot silently accept a missing/replaced claim.
pub(crate) fn verify_recorded<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    row: &VertexRow,
    entry: &Entry,
) -> Result<bool, KernelError> {
    cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
    if !covered_class(entry.proposal.class) {
        return Ok(true);
    }
    let Some(claim_row) = db.vertex(entry_outcome_vid(&entry.proposal))? else {
        return Ok(db.vertex(coverage_vid(book.book_id))?.is_none() && original(db, row)?);
    };
    if !is_entry_claim(&claim_row) {
        return Ok(false);
    }
    let claim = claim_of(&claim_row)?;
    if claim != EntryClaim::new(entry, row.vid, claim.recovered_from)? || !original(db, &claim_row)?
    {
        return Ok(false);
    }
    match claim.recovered_from {
        None => Ok(claim_row.created_at == row.created_at),
        Some(basis) => {
            let Some(coverage_row) = db.vertex(coverage_vid(book.book_id))? else {
                return Ok(false);
            };
            let coverage = coverage_of(db, book, &coverage_row)?;
            Ok(coverage.basis == basis
                && row.created_at <= basis
                && claim_row.created_at == coverage_row.created_at
                && keys::contains(None, db, &coverage, coverage_row.created_at, claim_row.vid)?)
        }
    }
}
