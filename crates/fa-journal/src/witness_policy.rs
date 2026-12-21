//! Book-level journaled `WitnessPolicy` and `TrustAnchorSet` with rotation
//! (plan §13.5; `FA-INV-14.witnessed`; `FA-THR-05`; bead `fa-qtfd`).
//!
//! Transparency checkpoints bind `witness_policy_oid` to the active policy
//! generation as known at `through_seq` (`None` before any policy is activated,
//! preserving byte-for-byte backwards compatibility for books without a policy).
//!
//! Each generation (`0, 1, …`) is recorded at target-derived slot
//! [`witness_policy_slot_vid`] as an immutable `PolicyControl` entry
//! (`SchemaChange` kind [`SCHEMA_CHANGE_WITNESS_POLICY`], body
//! `fa:witness-policy:v1`) under dual Human control (`sod_policy.toml#policy-activate`)
//! alongside its atomic idempotency outcome claim:
//! - Every witness public key is admitted before commit via the caller's strict
//!   Ed25519 curve-point / non-small-order checker (`check_public_key`), and no
//!   witness key may equal the book's own checkpoint publisher key;
//! - Anchors are stored in canonical ascending order of `signer_key_id`
//!   (`BLAKE3("fa:signer-key:v1" ‖ public_key)`), with `1 <= quorum <= anchors.len() <= 63`;
//! - Rotation (`generation > 0`) cryptographically links `previous_policy_oid`
//!   to the immediately preceding generation's digest and may declare an
//!   `overlap_through_seq` window during which retiring witnesses remain
//!   admissible alongside the incoming witness set for dual-quorum handoff.

use fa_model::symbols::label;
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, DecodeError, EntryClass, EntryOrigin, EntryPayload,
    Erasable, Id128, Oid, Reader, Writer, domain_digest, entry_mirrors,
};
use fa_policy::{Capability, Intent, Party, Profile};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::genesis::BookContext;
use crate::policy::{
    authorize_approvals, capability_admitted, capability_witness, epoch_witness, refusal, steward,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::same_props;

/// `SchemaChange.kind` of a book-level `WitnessPolicy` generation
/// (kinds 1–30 are already allocated).
pub const SCHEMA_CHANGE_WITNESS_POLICY: u16 = 31;

/// Domain string for [`WitnessPolicyRecord::policy_digest`].
pub const WITNESS_POLICY_DOMAIN: &[u8] = b"fa:witness-policy:v1";

/// Domain string for witness signer key IDs (matches `fa-notary` and `fa-verify`).
pub const WITNESS_SIGNER_KEY_DOMAIN: &[u8] = b"fa:signer-key:v1";

/// Wire format version for [`WitnessPolicyRecord`].
pub const WITNESS_POLICY_VERSION: u16 = 1;

/// Bounded policy generation chain depth per book.
pub const MAX_WITNESS_POLICY_GENERATIONS: u32 = 64;

/// Maximum distinct external witness keys per policy (1 slot reserved for the
/// book's own publisher signature inside `MAX_SIGNATURES = 64`).
pub const MAX_WITNESS_KEYS: usize = 63;

/// Maximum UTF-8 byte length of a witness anchor label.
pub const MAX_WITNESS_LABEL_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a witness policy justification string.
pub const MAX_JUSTIFICATION_BYTES: usize = 512;

const CITE: &str = "plan §13.5; FA-INV-14.witnessed / FA-THR-05 (a WitnessPolicy names k-of-n distinct external Ed25519 trust anchors under dual Human control and links every rotation to its predecessor)";

/// Signer key identifier matching `fa_notary::checkpoint::signer_key_id` and
/// `fa_verify::checkpoint::signer_key_id`: `BLAKE3("fa:signer-key:v1" ‖ public_key)`.
#[must_use]
pub fn witness_signer_key_id(public_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(WITNESS_SIGNER_KEY_DOMAIN);
    h.update(public_key);
    h.finalize().0
}

/// One external witness trust anchor named by a [`WitnessPolicyRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessAnchor {
    /// Raw 32-byte Ed25519 public key (validated on-curve and non-small-order at admission).
    pub public_key: [u8; 32],
    /// Concise human-readable label (e.g. firm or hardware-security-module name).
    pub label: String,
}

impl WitnessAnchor {
    #[must_use]
    pub fn new(public_key: [u8; 32], label: impl Into<String>) -> Self {
        Self {
            public_key,
            label: label.into(),
        }
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        witness_signer_key_id(&self.public_key)
    }
}

/// Canonical body of one journaled `WitnessPolicy` generation (`fa:witness-policy:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPolicyRecord {
    pub book_id: Id128,
    pub branch_id: Id128,
    /// Monotonic zero-based generation (`0, 1, …`).
    pub generation: u32,
    /// `None` for generation `0`; `Some(prev.policy_digest())` for every rotation.
    pub previous_policy_oid: Option<Oid>,
    /// Minimum distinct external witness signatures required (`1..=anchors.len()`).
    pub quorum: u16,
    /// Distinct external trust anchors, strictly ascending by [`WitnessAnchor::key_id`].
    pub anchors: Vec<WitnessAnchor>,
    /// Optional overlap cutoff (`CommitSeq`) during a rotation (`generation > 0`)
    /// through which checkpoints may still collect retiring-policy cosignatures
    /// alongside incoming-policy cosignatures for dual-quorum handoff.
    pub overlap_through_seq: Option<CommitSeq>,
    /// Concise non-empty rationale bound into the policy commitment.
    pub justification: String,
}

impl WitnessPolicyRecord {
    /// Construct a [`WitnessPolicyRecord`], canonically sorting `anchors` by
    /// `signer_key_id`. Duplicate keys remain present so [`Self::validate`]
    /// refuses them explicitly instead of silently deduplicating votes.
    #[must_use]
    pub fn new(
        book_id: Id128,
        generation: u32,
        previous_policy_oid: Option<Oid>,
        quorum: u16,
        mut anchors: Vec<WitnessAnchor>,
        overlap_through_seq: Option<CommitSeq>,
        justification: impl Into<String>,
    ) -> Self {
        anchors.sort_by_key(WitnessAnchor::key_id);
        Self {
            book_id,
            branch_id: Id128::TRUNK,
            generation,
            previous_policy_oid,
            quorum,
            anchors,
            overlap_through_seq,
            justification: justification.into(),
        }
    }

    /// Structural validation independent of chain state and Ed25519 curve checks.
    pub fn validate(&self) -> Result<(), String> {
        if self.branch_id != Id128::TRUNK {
            return Err("witness policy must target trunk".into());
        }
        if self.generation >= MAX_WITNESS_POLICY_GENERATIONS {
            return Err(format!(
                "generation {} exceeds maximum {}",
                self.generation,
                MAX_WITNESS_POLICY_GENERATIONS - 1
            ));
        }
        if self.generation == 0 {
            if self.previous_policy_oid.is_some() {
                return Err("generation 0 cannot cite a previous_policy_oid".into());
            }
            if self.overlap_through_seq.is_some() {
                return Err("generation 0 cannot declare an overlap_through_seq window".into());
            }
        } else if self.previous_policy_oid.is_none() {
            return Err(format!(
                "rotation generation {} must cite previous_policy_oid",
                self.generation
            ));
        }
        if self.anchors.is_empty() || self.anchors.len() > MAX_WITNESS_KEYS {
            return Err(format!(
                "witness policy requires 1..={MAX_WITNESS_KEYS} witness anchors, got {}",
                self.anchors.len()
            ));
        }
        let max_quorum = u16::try_from(self.anchors.len()).unwrap_or(u16::MAX);
        if self.quorum == 0 || self.quorum > max_quorum {
            return Err(format!(
                "quorum {} must be between 1 and anchor count {}",
                self.quorum,
                self.anchors.len()
            ));
        }
        let mut prev_id: Option<[u8; 32]> = None;
        for anchor in &self.anchors {
            if anchor.label.is_empty()
                || anchor.label.len() > MAX_WITNESS_LABEL_BYTES
                || anchor.label.trim() != anchor.label
                || anchor.label.chars().any(char::is_control)
            {
                return Err(format!(
                    "witness label must be 1..={MAX_WITNESS_LABEL_BYTES} trimmed non-control UTF-8 bytes"
                ));
            }
            let id = anchor.key_id();
            if let Some(prev) = prev_id
                && id <= prev
            {
                return Err(
                    "witness anchors must be strictly ascending by signer_key_id with no duplicate keys"
                        .into(),
                );
            }
            prev_id = Some(id);
        }
        if self.justification.is_empty()
            || self.justification.len() > MAX_JUSTIFICATION_BYTES
            || self.justification.trim() != self.justification
            || self.justification.chars().any(char::is_control)
        {
            return Err(format!(
                "justification must be 1..={MAX_JUSTIFICATION_BYTES} trimmed non-control UTF-8 bytes"
            ));
        }
        Ok(())
    }

    /// Validate structural rules plus strict chain continuity against `prev`.
    pub fn check(
        &self,
        expected_generation: u32,
        prev: Option<&ActiveWitnessPolicy>,
    ) -> Result<(), String> {
        self.validate()?;
        if self.generation != expected_generation {
            return Err(format!(
                "expected witness policy generation {expected_generation}, got {}",
                self.generation
            ));
        }
        match (expected_generation, prev) {
            (0, None) => Ok(()),
            (0, Some(_)) => Err("generation 0 cannot follow an existing witness policy".into()),
            (_, None) => {
                Err("rotation generation requires an existing prior witness policy".into())
            }
            (_, Some(prior)) => {
                if prior.record.book_id != self.book_id || prior.record.branch_id != self.branch_id
                {
                    return Err("witness policy rotation names another book or branch".into());
                }
                if self.previous_policy_oid != Some(Oid(prior.policy_digest)) {
                    return Err(
                        "previous_policy_oid does not match the active witness policy digest"
                            .into(),
                    );
                }
                if self.quorum == prior.record.quorum && self.anchors == prior.record.anchors {
                    return Err(
                        "witness policy rotation must change the quorum or trust-anchor set".into(),
                    );
                }
                if let Some(until) = self.overlap_through_seq
                    && until <= prior.recorded_at
                {
                    return Err(format!(
                        "overlap_through_seq {} must be strictly after prior policy recorded_at {}",
                        until.0, prior.recorded_at.0
                    ));
                }
                Ok(())
            }
        }
    }

    /// Whether `key_id` is an authorized witness anchor in this policy.
    #[must_use]
    pub fn contains_key_id(&self, key_id: &[u8; 32]) -> bool {
        self.anchors
            .binary_search_by_key(key_id, WitnessAnchor::key_id)
            .is_ok()
    }

    /// Deterministic canonical bytes (`fa:witness-policy:v1`).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(256);
        w.u16(WITNESS_POLICY_VERSION)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u32(self.generation)
            .opt(self.previous_policy_oid.as_ref(), |w, oid| {
                w.fixed(&oid.0);
            })
            .u16(self.quorum)
            .list(&self.anchors, |w, anchor| {
                w.fixed(&anchor.public_key).str(&anchor.label);
            })
            .opt(self.overlap_through_seq.as_ref(), |w, seq| {
                w.u64(seq.0);
            })
            .str(&self.justification);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode a [`WitnessPolicyRecord`] from its canonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.u16("witness_policy.version")? != WITNESS_POLICY_VERSION {
            return Err(r.invalid("witness_policy.version"));
        }
        let book_id = Id128(r.fixed::<16>("witness_policy.book_id")?);
        let branch_id = Id128(r.fixed::<16>("witness_policy.branch_id")?);
        let generation = r.u32("witness_policy.generation")?;
        let previous_policy_oid = r.opt("witness_policy.previous_policy_oid", |r| {
            r.fixed::<32>("witness_policy.previous_policy_oid").map(Oid)
        })?;
        let quorum = r.u16("witness_policy.quorum")?;
        let anchors = r.list(MAX_WITNESS_KEYS, "witness_policy.anchors", |r| {
            let public_key = r.fixed::<32>("witness_anchor.public_key")?;
            let label = r
                .str(MAX_WITNESS_LABEL_BYTES, "witness_anchor.label")?
                .to_string();
            Ok(WitnessAnchor { public_key, label })
        })?;
        let overlap_through_seq = r.opt("witness_policy.overlap_through_seq", |r| {
            r.u64("witness_policy.overlap_through_seq").map(CommitSeq)
        })?;
        let justification = r
            .str(MAX_JUSTIFICATION_BYTES, "witness_policy.justification")?
            .to_string();
        let record = Self {
            book_id,
            branch_id,
            generation,
            previous_policy_oid,
            quorum,
            anchors,
            overlap_through_seq,
            justification,
        };
        if record.validate().is_err() {
            return Err(r.invalid("witness_policy.record"));
        }
        r.finish()?;
        Ok(record)
    }

    /// Content-addressed policy digest
    /// (`H("fa:witness-policy:v1" ‖ len_u32_le ‖ canonical_bytes)`).
    pub fn policy_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            WITNESS_POLICY_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }
}

/// Deterministic `VId` of the immutable `PolicyControl` entry recording
/// `book`'s witness policy `generation`:
/// `H("fa:vid:witness-policy:v1" ‖ book ‖ u32 generation)`.
#[must_use]
pub fn witness_policy_slot_vid(book: Id128, generation: u32) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:witness-policy:v1");
    h.update(&book.0);
    h.update(&generation.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Extract the [`WitnessPolicyRecord`] carried by `proposal`, if it is a
/// witness-policy activation control.
#[must_use]
pub fn record_of(proposal: &EntryPayload) -> Option<WitnessPolicyRecord> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_WITNESS_POLICY,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            WitnessPolicyRecord::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

/// Build the `PolicyControl` proposal that activates `record`. Two independent
/// Human approvers bind its `proposal_digest()` before
/// [`activate_witness_policy`] commits it.
pub fn witness_policy_proposal(
    book: &BookContext,
    preparer: VId,
    record: &WitnessPolicyRecord,
    effective_date: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    let canonical_bytes = record.canonical_bytes()?;
    let digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&canonical_bytes]);
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date,
        document_date: None,
        description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_WITNESS_POLICY,
            canonical_bytes,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::POLICY_ACTIVATION,
            spec_body_digest: digest,
        },
        principal_ref: preparer,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })
}

/// Request to activate or rotate a [`WitnessPolicyRecord`] under dual Human control.
#[derive(Clone, Debug)]
pub struct WitnessPolicyActivationRequest {
    pub record: WitnessPolicyRecord,
    pub proposal: EntryPayload,
    pub capability: Capability,
    pub approvals: Vec<ApprovalRef>,
    /// The book's own checkpoint publisher public key (never admissible as a witness).
    pub publisher_public_key: [u8; 32],
}

/// Outcome of [`activate_witness_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPolicyActivated {
    pub generation: u32,
    pub quorum: u16,
    pub anchor_count: usize,
    pub policy_digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub security_policy_epoch: u64,
    pub already_recorded: bool,
}

/// One journaled generation of a book's attested [`WitnessPolicyRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveWitnessPolicy {
    pub record: WitnessPolicyRecord,
    pub policy_digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

fn corrupt(message: String) -> KernelError {
    KernelError::Corrupt(message)
}

/// Point-read the book's full witness-policy generation chain (`0, 1, …`)
/// through `read`, authenticating every control entry, mirror, chain link, and
/// atomic outcome claim.
pub fn policy_chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    let mut out = Vec::new();
    for generation in 0..MAX_WITNESS_POLICY_GENERATIONS {
        let vid = witness_policy_slot_vid(book.book_id, generation);
        let Some(row) = read(vid)? else {
            break;
        };
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL) {
            return Err(corrupt(format!(
                "witness policy slot {:032x} is not a PolicyControl entry",
                vid.0
            )));
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if row.labels != vec![label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || !crate::outcome::verify_witness_policy_recorded_at(db, &row, &entry, at)?
        {
            return Err(corrupt(format!(
                "witness policy control {:032x} failed mirror or outcome verification",
                vid.0
            )));
        }
        let Some(record) = record_of(&entry.proposal) else {
            return Err(corrupt(format!(
                "witness policy control {:032x} does not decode as fa:witness-policy:v1",
                vid.0
            )));
        };
        if record.book_id != book.book_id || record.check(generation, out.last()).is_err() {
            return Err(corrupt(format!(
                "witness policy control {:032x} violates chain invariants",
                vid.0
            )));
        }
        let canonical_bytes = record.canonical_bytes()?;
        let policy_digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&canonical_bytes]);
        out.push(ActiveWitnessPolicy {
            record,
            policy_digest,
            canonical_bytes,
            control_entry: vid,
            recorded_at: row.created_at,
        });
    }
    Ok(out)
}

/// Full witness-policy generation chain inside an active [`WriteTxn`],
/// reading every occupied slot plus the terminating absent slot as SSI
/// point witnesses (so a concurrent witness-policy activation/rotation
/// conflicts cleanly under first-committer-wins).
pub(crate) fn witness_policy_chain_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    policy_chain(db, book, txn.basis(), |vid| Ok(txn.vertex(db, vid)?))
}

/// Full witness-policy generation chain as of historical `at`.
pub fn witness_policy_chain_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    policy_chain(db, book, at, |vid| Ok(db.vertex_at(vid, at)?))
}

/// Active witness policy as of historical `at` (`None` before first activation).
pub fn witness_policy_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Option<ActiveWitnessPolicy>, KernelError> {
    Ok(witness_policy_chain_at(db, book, at)?.into_iter().last())
}

/// Active witness policy at current frontier (`None` before first activation).
pub fn witness_policy<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<Option<ActiveWitnessPolicy>, KernelError> {
    witness_policy_at(db, book, db.frontier()?)
}

/// Whether `witness_key_id` is authorized to cosign a checkpoint covering
/// `through_seq` given the witness-policy chain through `through_seq`.
///
/// - When no policy is active (`chain.is_empty()`), any valid external witness
///   key may cosign (pre-policy compatibility).
/// - When a policy is active, `witness_key_id` is authorized if it appears in
///   the active policy's anchors **or**, during an active rotation overlap
///   window (`active.record.overlap_through_seq.is_some_and(|u| through_seq <= u)`),
///   in the immediately preceding generation's anchors.
#[must_use]
pub fn witness_authorized_for_checkpoint(
    chain: &[ActiveWitnessPolicy],
    through_seq: CommitSeq,
    witness_key_id: &[u8; 32],
) -> bool {
    let Some(active) = chain.last() else {
        return true;
    };
    if active.record.contains_key_id(witness_key_id) {
        return true;
    }
    if let Some(overlap_until) = active.record.overlap_through_seq
        && through_seq <= overlap_until
        && let Some(prev) = chain.len().checked_sub(2).and_then(|i| chain.get(i))
    {
        return prev.record.contains_key_id(witness_key_id);
    }
    false
}

fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    req: &WitnessPolicyActivationRequest,
    proposal_digest: &[u8; 32],
    policy_digest: [u8; 32],
    canonical_bytes: Vec<u8>,
) -> Outcome<WitnessPolicyActivated> {
    let record = &req.record;
    let proposal = &req.proposal;
    let approvals = &req.approvals;
    if !crate::entry_storage::has_class_mirror(row, EntryClass::POLICY_CONTROL) {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "witness policy generation {} is already recorded at {:032x} with different content",
                record.generation, row.vid.0
            ),
            "plan §4.9 (identity is derived from the slot/key; content is bound by proposal_digest)",
            "resubmit the identical activation proposal to receive the recorded outcome, or target the next generation",
        )
    };
    if stored.proposal.class != EntryClass::POLICY_CONTROL
        || stored.proposal.book_id != book.book_id
        || stored.proposal.principal_ref != proposal.principal_ref
        || stored.proposal.idempotency_key != proposal.idempotency_key
        || stored.proposal.control != proposal.control
        || stored.proposal.origin != proposal.origin
        || stored.approvals != *approvals
        || row.labels != vec![label::ENTRY]
        || !same_props(&row.props, &entry_mirrors(&stored)?)
        || !crate::outcome::verify_witness_policy_recorded(db, row, &stored)?
    {
        return Ok(Err(conflict()));
    }
    if &stored.proposal_digest != proposal_digest {
        match (
            stored.proposal.semantic_digest(&book.seal_key),
            proposal.semantic_digest(&book.seal_key),
        ) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(_), Ok(_)) => return Ok(Err(conflict())),
            (Err(fa_model::EntryError::Sealed(_)), _)
            | (_, Err(fa_model::EntryError::Sealed(_))) => {
                return Ok(Err(Refusal::new(
                    code::EQUIVALENCE_UNVERIFIABLE,
                    exit::CONFLICT,
                    "a sealed field cannot be opened to compare the witness policy retry",
                    "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                    "resubmit the original prepared activation proposal bytes",
                )));
            }
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        }
    }
    let epoch = crate::policy::security_policy_epoch_at(db, row.created_at)?;
    Ok(Ok(WitnessPolicyActivated {
        generation: record.generation,
        quorum: record.quorum,
        anchor_count: record.anchors.len(),
        policy_digest,
        canonical_bytes,
        control_entry: row.vid,
        recorded_at: row.created_at,
        security_policy_epoch: epoch,
        already_recorded: true,
    }))
}

/// Activate or rotate a book-level [`WitnessPolicyRecord`] under dual Human
/// control (plan §13.5, §14.3; `FA-INV-14.witnessed`; `fa-qtfd`).
///
/// Enforces:
/// 1. Structural validity, non-small-order Ed25519 curve-point admission on
///    every anchor key via `check_public_key`, and publisher-vs-witness
///    disjointness before any storage read;
/// 2. Human capability holding `Op::RuleChange` before any storage read
///    (doctrine 8; Agents and System profiles can never change witness trust);
/// 3. Dual Human control via `sod_policy.toml#policy-activate` (two independent
///    Human approvers excluding the preparer, honoring `session_lineage` and
///    `model_family`);
/// 4. Strict sequential generation and `previous_policy_oid` continuity under
///    SSI, committed atomically with its outcome claim.
pub async fn activate_witness_policy<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: WitnessPolicyActivationRequest,
    check_public_key: impl Fn(&[u8; 32]) -> Result<(), String>,
) -> Outcome<WitnessPolicyActivated> {
    if let Err(why) = req.record.validate() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("witness policy is invalid: {why}"),
            CITE,
            "supply 1..=63 distinct witness anchors sorted by key id, a valid quorum, and a non-empty justification",
        )));
    }
    if req.record.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the witness policy names another book",
            "plan §2.2",
            "set record.book_id to this book's book_id",
        )));
    }
    let publisher_key_id = witness_signer_key_id(&req.publisher_public_key);
    for anchor in &req.record.anchors {
        if let Err(why) = check_public_key(&anchor.public_key) {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "witness anchor `{}` has an untrustable Ed25519 public key: {why}",
                    anchor.label
                ),
                CITE,
                "supply a validly generated Ed25519 witness public key from `fa checkpoint witness-key`",
            )));
        }
        if anchor.key_id() == publisher_key_id {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "witness anchor `{}` cannot reuse the book's own checkpoint publisher key",
                    anchor.label
                ),
                CITE,
                "use independent external witness keys distinct from the book's publisher key",
            )));
        }
    }
    let expected_bytes = req.record.canonical_bytes()?;
    let expected_digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&expected_bytes]);
    let proposal = &req.proposal;
    let valid_proposal = match (&proposal.control, &proposal.origin, proposal.validate()) {
        (
            Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_WITNESS_POLICY,
                canonical_bytes,
            }),
            EntryOrigin::Control {
                control_kind,
                spec_body_digest,
            },
            Ok(()),
        ) => {
            proposal.class == EntryClass::POLICY_CONTROL
                && *control_kind == ControlKind::POLICY_ACTIVATION
                && *spec_body_digest == expected_digest
                && *canonical_bytes == expected_bytes
                && proposal.base_totals.is_none()
                && proposal.effective_period.is_none()
                && proposal.extensions.is_empty()
                && !proposal.idempotency_key.is_empty()
        }
        _ => false,
    };
    if !valid_proposal {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "witness policy activation requires a valid PolicyControl proposal matching the WitnessPolicyRecord",
            CITE,
            "build the proposal with fa_journal::witness_policy_proposal",
        )));
    }
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the witness policy activation names another book or a branch",
            "plan §2.2",
            "activate on this book's trunk",
        )));
    }
    // Doctrine 8: Human authority admitted before any storage observation.
    if req.capability.profile() != Profile::Human {
        return Ok(Err(Refusal::new(
            if req.capability.profile() == Profile::Agent {
                fa_policy::denial::code::AGENT_TRUNK
            } else {
                code::CAPABILITY
            },
            exit::SAFETY,
            format!(
                "{} capability cannot activate a witness policy; only a Human principal holding `rule_change` may govern checkpoint witness trust anchors",
                req.capability.profile()
            ),
            CITE,
            "activate under a Human capability holding `rule_change` with dual Human approval",
        )));
    }
    let steward = steward()?;
    let key = fa_policy::sod::control_key("PolicyControl", None, "Activate");
    let Some(op) = steward.preparer_op(&key) else {
        return Err(KernelError::Corrupt(
            "sod_policy.toml has no policy-activate rule".into(),
        ));
    };
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(refusal(&d)));
    }
    let at = db.frontier()?;
    if let Err(d) = fa_policy::current(&req.capability, at) {
        return Ok(Err(refusal(&d)));
    }
    if let Err(r) = capability_admitted(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }

    let proposal_digest = proposal.proposal_digest()?;
    let slot_vid = witness_policy_slot_vid(book.book_id, req.record.generation);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        slot_vid,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, slot_vid)? {
        txn.abort();
        return recorded_or_conflict(
            db,
            book,
            &row,
            &req,
            &proposal_digest,
            expected_digest,
            expected_bytes,
        );
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }

    let epoch = epoch_witness(&txn, db)?;
    let preparer = Party::for_capability(proposal.principal_ref, &req.capability);
    if let Err(r) = authorize_approvals(
        &txn,
        db,
        book,
        &req.approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }

    // Witness the existing policy chain so generation continuity and
    // previous_policy_oid linkage are enforced atomically under SSI.
    let existing = policy_chain(db, book, at, |vid| Ok(txn.vertex(db, vid)?))?;
    let expected_generation = u32::try_from(existing.len()).unwrap_or(u32::MAX);
    if let Err(why) = req.record.check(expected_generation, existing.last()) {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("witness policy transition refused: {why}"),
            CITE,
            format!(
                "activate generation {expected_generation} referencing the active witness policy digest"
            ),
        )));
    }
    if let Some(overlap_until) = req.record.overlap_through_seq
        && overlap_until <= at
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "overlap_through_seq {} must exceed current frontier {} so checkpoints after activation can collect dual quorums",
                overlap_until.0, at.0
            ),
            CITE,
            "choose overlap_through_seq > current known-at sequence, or omit it for an immediate cutover",
        )));
    }

    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mut batch = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
    batch.create_vertex(slot_vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_witness_policy_control(&mut batch, &entry, slot_vid)?;
    if let Err(e) = txn.write(db, batch) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(WitnessPolicyActivated {
            generation: req.record.generation,
            quorum: req.record.quorum,
            anchor_count: req.record.anchors.len(),
            policy_digest: expected_digest,
            canonical_bytes: expected_bytes,
            control_entry: slot_vid,
            recorded_at: seq,
            security_policy_epoch: epoch,
            already_recorded: false,
        })),
        Err(
            WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { .. })
            | WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_)),
        ) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "a concurrent commit invalidated a witness this witness policy activation read",
            "FG-LAW-FCW-01 (first committer wins)",
            "re-read the book's policy epoch and witness policy chain and retry",
        ))),
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(slot_vid)? {
            Some(row) => recorded_or_conflict(
                db,
                book,
                &row,
                &req,
                &proposal_digest,
                expected_digest,
                expected_bytes,
            ),
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_policy_record_codec_round_trips_and_rejects_malformed_inputs() {
        let book = Id128([0x42; 16]);
        let w1 = WitnessAnchor::new([0x11; 32], "firm-alpha");
        let w2 = WitnessAnchor::new([0x22; 32], "firm-beta");
        let rec = WitnessPolicyRecord::new(
            book,
            0,
            None,
            2,
            vec![w2.clone(), w1.clone()],
            None,
            "Board-approved 2-of-2 external witness quorum",
        );
        assert!(rec.validate().is_ok());
        let bytes = rec.canonical_bytes().unwrap();
        let decoded = WitnessPolicyRecord::decode(&bytes).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(
            decoded.policy_digest().unwrap(),
            rec.policy_digest().unwrap()
        );

        // Planted negative 1: duplicate witness key is refused even after new() sorts.
        let dup = WitnessPolicyRecord::new(
            book,
            0,
            None,
            1,
            vec![w1.clone(), w1.clone()],
            None,
            "Duplicate anchor must fail",
        );
        assert!(dup.validate().is_err());

        // Planted negative 2: quorum > anchors.len() refused.
        let bad_quorum = WitnessPolicyRecord::new(
            book,
            0,
            None,
            3,
            vec![w1.clone(), w2.clone()],
            None,
            "Impossible quorum",
        );
        assert!(bad_quorum.validate().is_err());

        // Planted negative 3: generation 0 with previous_policy_oid refused.
        let mut bad_gen0 = rec.clone();
        bad_gen0.previous_policy_oid = Some(Oid([0x99; 32]));
        assert!(bad_gen0.validate().is_err());

        // Planted negative 4: generation 1 without previous_policy_oid refused.
        let bad_gen1 = WitnessPolicyRecord::new(
            book,
            1,
            None,
            1,
            vec![w1],
            Some(CommitSeq(50)),
            "Missing predecessor link",
        );
        assert!(bad_gen1.validate().is_err());

        // Planted negative 5: trailing bytes refused by decode.
        let mut trailed = bytes;
        trailed.push(0);
        assert!(WitnessPolicyRecord::decode(&trailed).is_err());
    }
}
