//! Journaled Principal vertices and metadata chains (plan §4.6, §14.3, Appendix A
//! `Principal`, bead fa-651f).
//!
//! Each generation of a principal's metadata is recorded atomically as:
//! 1. an immutable `PolicyControl` entry (`SchemaChange` kind
//!    [`SCHEMA_CHANGE_PRINCIPAL`], body `fa:principal:v1`) at target-derived
//!    slot [`principal_generation_vid`], with its atomic idempotency outcome
//!    claim; and
//! 2. an immutable `label::PRINCIPAL` graph vertex at [`principal_vertex_vid`]
//!    linked via `GENERATED_BY` to the control entry (and `SUPERSEDES` to the
//!    prior generation's `Principal` vertex when `generation > 0`).
//!
//! Because every slot is derived deterministically from `(book, principal,
//! generation)`, the posting kernel reads a principal's current metadata by
//! bounded point reads (`0, 1, …` until the first absent slot) inside the write
//! transaction. Those reads become SSI witnesses, so a concurrent principal
//! metadata rotation invalidates an in-flight SoD decision (first committer
//! wins).

use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload, Id128, entry_mirrors,
};
use fa_policy::{Capability, Intent, Op, PrincipalError, PrincipalRecord, Profile};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{book_root, edge_id, same_props, scalar_bytes, scalar_text};

/// `SchemaChange.kind` of a journaled `Principal` metadata generation
/// (kinds 1–28 are already allocated).
pub const SCHEMA_CHANGE_PRINCIPAL: u16 = 29;

const CITE: &str =
    "plan §4.6, §14.3 (journaled Principal vertices and model_family SoD; bead fa-651f)";

/// Deterministic `VId` of the immutable `PolicyControl` entry recording
/// `principal`'s metadata `generation`:
/// `H("fa:vid:principal-gen:v1" ‖ book ‖ principal ‖ u32 generation)`.
#[must_use]
pub fn principal_generation_vid(book: Id128, principal: VId, generation: u32) -> VId {
    slot(b"fa:vid:principal-gen:v1", book, principal, generation)
}

/// Deterministic `VId` of the immutable `label::PRINCIPAL` graph vertex
/// materialized for `principal`'s `generation`:
/// `H("fa:vid:principal-vertex:v1" ‖ book ‖ principal ‖ u32 generation)`.
#[must_use]
pub fn principal_vertex_vid(book: Id128, principal: VId, generation: u32) -> VId {
    slot(b"fa:vid:principal-vertex:v1", book, principal, generation)
}

fn slot(domain: &[u8], book: Id128, principal: VId, generation: u32) -> VId {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&book.0);
    h.update(&principal.0.to_le_bytes());
    h.update(&generation.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Extract the [`PrincipalRecord`] carried by `proposal`, if it is a
/// principal-registration control.
#[must_use]
pub fn record_of(proposal: &EntryPayload) -> Option<PrincipalRecord> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_PRINCIPAL,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            PrincipalRecord::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

/// One journaled generation of a book's `Principal` metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredPrincipal {
    pub record: PrincipalRecord,
    pub control_entry: VId,
    pub principal_vertex: VId,
    pub recorded_at: CommitSeq,
}

/// Request to register (generation 0) or append a new generation of a
/// journaled `Principal` vertex in a book.
#[derive(Clone, Debug)]
pub struct PrincipalRegistrationRequest {
    /// Must be a `Human` capability holding `Op::IssueCapability` (an Agent
    /// cannot self-declare or alter principal metadata or model families).
    pub capability: Capability,
    pub record: PrincipalRecord,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: fa_model::Erasable<String>,
}

/// Receipt of a registered (or idempotently replayed) `Principal` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalRecorded {
    pub principal: VId,
    pub generation: u32,
    pub record_digest: [u8; 32],
    pub control_entry: VId,
    pub principal_vertex: VId,
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

fn principal_refusal(error: &PrincipalError) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        error.to_string(),
        CITE,
        "supply a valid PrincipalRecord with matching principal_vid(display_name), monotonic generation, and a non-empty model_family for Agent principals",
    )
}

fn corrupt(message: String) -> KernelError {
    KernelError::Corrupt(message)
}

/// Point-read `principal`'s full generation chain (`0, 1, …`) through `read`,
/// authenticating every control entry, mirror, and atomic outcome claim.
pub fn chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<RegisteredPrincipal>, KernelError> {
    let mut out = Vec::new();
    for generation in 0..fa_policy::MAX_PRINCIPAL_GENERATIONS {
        let vid = principal_generation_vid(book.book_id, principal, generation);
        let Some(row) = read(vid)? else {
            break;
        };
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL) {
            return Err(corrupt(format!(
                "principal slot {:032x} is not a PolicyControl entry",
                vid.0
            )));
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if row.labels != vec![label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || !crate::outcome::verify_principal_record_recorded_at(db, &row, &entry, at)?
        {
            return Err(corrupt(format!(
                "principal control {:032x} failed mirror or outcome verification",
                vid.0
            )));
        }
        let Some(record) = record_of(&entry.proposal) else {
            return Err(corrupt(format!(
                "principal control {:032x} does not decode as fa:principal:v1",
                vid.0
            )));
        };
        let prev = out.last().map(|r: &RegisteredPrincipal| &r.record);
        if record.book_id != book.book_id
            || record.principal != principal
            || record.check(generation, prev).is_err()
        {
            return Err(corrupt(format!(
                "principal control {:032x} violates chain invariants",
                vid.0
            )));
        }
        out.push(RegisteredPrincipal {
            record,
            control_entry: vid,
            principal_vertex: principal_vertex_vid(book.book_id, principal, generation),
            recorded_at: row.created_at,
        });
    }
    Ok(out)
}

/// Latest registered generation of `principal` as of `at` (historical read).
pub fn current_principal_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    at: CommitSeq,
) -> Result<Option<RegisteredPrincipal>, KernelError> {
    let items = chain(db, book, principal, at, |vid| Ok(db.vertex_at(vid, at)?))?;
    Ok(items.into_iter().last())
}

/// Latest registered generation of `principal` at current frontier.
pub fn current_principal<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Result<Option<RegisteredPrincipal>, KernelError> {
    current_principal_at(db, book, principal, db.frontier()?)
}

/// Latest registered generation of `principal` point-read inside `txn` (every
/// probe becomes an SSI transaction witness so concurrent rotations conflict).
pub(crate) fn current_principal_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Result<Option<RegisteredPrincipal>, KernelError> {
    let at = db.frontier()?;
    let items = chain(db, book, principal, at, |vid| Ok(txn.vertex(db, vid)?))?;
    Ok(items.into_iter().last())
}

/// Build the canonical mirrors for the `label::PRINCIPAL` graph vertex.
fn principal_vertex_props(
    record: &PrincipalRecord,
    canonical_bytes: &[u8],
    record_digest: &[u8; 32],
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, CanonicalScalar)>, KernelError> {
    Ok(vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("principal.payload", canonical_bytes.to_vec())?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("principal.digest", record_digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("principal.book_id", record.book_id.0.to_vec())?,
        ),
        (
            property::NAME,
            scalar_text("principal.name", &record.display_name)?,
        ),
        (
            property::TARGET_REF,
            scalar_bytes(
                "principal.target_ref",
                record.principal.0.to_le_bytes().to_vec(),
            )?,
        ),
        (
            property::GENERATION,
            CanonicalScalar::Int(i64::from(record.generation)),
        ),
    ])
}

/// Register a new `Principal` (generation 0) or append a new metadata
/// generation (`g > 0`), materializing both the immutable `PolicyControl`
/// journal entry and the `label::PRINCIPAL` graph vertex atomically.
pub async fn register_principal<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PrincipalRegistrationRequest,
) -> Outcome<PrincipalRecorded> {
    let issuer = req.capability.holder();
    if req.capability.profile() != Profile::Human {
        return Ok(Err(Refusal::new(
            if req.capability.profile() == Profile::Agent {
                fa_policy::denial::code::AGENT_TRUNK
            } else {
                code::CAPABILITY
            },
            exit::SAFETY,
            format!(
                "{} capability cannot register Principal vertices; only a Human principal holding `issue_capability` may govern principal identities",
                req.capability.profile()
            ),
            CITE,
            "register principal identities under a Human capability holding `issue_capability`",
        )));
    }
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: issuer,
            trunk: true,
            op: Op::IssueCapability,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(crate::policy::refusal(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    if req.record.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "PrincipalRecord names another book",
            CITE,
            "supply this book's book_id on PrincipalRecord",
        )));
    }
    if let Err(error) = req.record.validate() {
        return Ok(Err(principal_refusal(&error)));
    }
    let canonical_bytes = req
        .record
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
    let record_digest = req
        .record
        .record_digest()
        .map_err(|e| KernelError::Model(e.into()))?;
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date: req.effective_date,
        document_date: None,
        description: req.description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_PRINCIPAL,
            canonical_bytes: canonical_bytes.clone(),
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: req.idempotency_key,
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::POLICY_ACTIVATION,
            spec_body_digest: record_digest,
        },
        principal_ref: issuer,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    if proposal.validate().is_err() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "the principal registration is not a valid PolicyControl entry (a non-empty idempotency key is required)",
            CITE,
            "supply a non-empty --key",
        )));
    }
    let vid = principal_generation_vid(book.book_id, req.record.principal, req.record.generation);
    let vertex_vid =
        principal_vertex_vid(book.book_id, req.record.principal, req.record.generation);
    let entry = proposal.seal(Vec::new(), None)?;
    let receipt = |recorded_at, already_recorded| PrincipalRecorded {
        principal: req.record.principal,
        generation: req.record.generation,
        record_digest,
        control_entry: vid,
        principal_vertex: vertex_vid,
        recorded_at,
        already_recorded,
    };
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = crate::policy::capability_key_witness(&txn, db, &entry.proposal, vid)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        return Ok(recorded(db, book, &row, &entry)?.map(|seq| receipt(seq, true)));
    }
    let at = db.frontier()?;
    let existing = chain(db, book, req.record.principal, at, |v| {
        Ok(txn.vertex(db, v)?)
    })?;
    let expected_generation = u32::try_from(existing.len())
        .map_err(|_| corrupt("principal generation chain beyond u32".into()))?;
    if let Err(error) = req
        .record
        .check(expected_generation, existing.last().map(|r| &r.record))
    {
        txn.abort();
        return Ok(Err(principal_refusal(&error)));
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&entry.proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_principal_record_control(&mut in_book, &entry, vid)?;
    in_book.create_vertex(
        vertex_vid,
        vec![label::PRINCIPAL],
        principal_vertex_props(&req.record, &canonical_bytes, &record_digest)?,
    );
    in_book.add_edge(
        edge_id(relation::IN_BOOK, vertex_vid, book_root()),
        vertex_vid,
        book_root(),
        Vec::new(),
    );
    let mut generated_by = WriteBatch::new(relation::GENERATED_BY);
    generated_by.add_edge(
        edge_id(relation::GENERATED_BY, vertex_vid, vid),
        vertex_vid,
        vid,
        Vec::new(),
    );
    // An ordinary write fixes one relation for the whole transaction.
    // Stage the dependent edges after their vertices in one ordered write.
    let mut batches = vec![in_book, generated_by];
    if let Some(prev) = existing.last() {
        let mut supersedes = WriteBatch::new(relation::SUPERSEDES);
        supersedes.add_edge(
            edge_id(relation::SUPERSEDES, vertex_vid, prev.principal_vertex),
            vertex_vid,
            prev.principal_vertex,
            Vec::new(),
        );
        batches.push(supersedes);
    }
    txn.write_ordered(db, batches)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(receipt(seq, false))),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!(
                    "a concurrent commit invalidated the principal registration witness: {detail}"
                ),
                "FG-LAW-FCW-01 (first committer wins)",
                "retry the principal registration against the new frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(vid)? {
            Some(row) => Ok(recorded(db, book, &row, &entry)?.map(|seq| receipt(seq, true))),
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

fn recorded<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    requested: &Entry,
) -> Outcome<CommitSeq> {
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "principal slot {:032x} already holds a different registration",
                row.vid.0
            ),
            CITE,
            "retry the original registration with its original idempotency key or register the next generation",
        )
    };
    if !crate::entry_storage::has_class_mirror(row, EntryClass::POLICY_CONTROL) {
        return Ok(Err(conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    let recorded_at = row.created_at;
    if stored.proposal.book_id != book.book_id
        || stored.proposal.principal_ref != requested.proposal.principal_ref
        || stored.proposal.idempotency_key != requested.proposal.idempotency_key
        || stored.proposal.control != requested.proposal.control
        || stored.proposal.origin != requested.proposal.origin
        || row.labels != vec![label::ENTRY]
        || !same_props(&row.props, &entry_mirrors(&stored)?)
        || !crate::outcome::verify_principal_record_recorded(db, row, &stored)?
    {
        return Ok(Err(conflict()));
    }
    // FA-INV-09 binds the entire request, including the date and description.
    // The facade seals that description with fresh randomness on each call.
    if stored.proposal_digest == requested.proposal_digest {
        return Ok(Ok(recorded_at));
    }
    match (
        stored.proposal.semantic_digest(&book.seal_key),
        requested.proposal.semantic_digest(&book.seal_key),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(Ok(recorded_at)),
        (Ok(_), Ok(_)) => Ok(Err(conflict())),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                "a sealed field cannot be opened to compare the principal registration retry",
                "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                "resubmit the original prepared request bytes",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}
