//! Book-level attested `ExternalEvidencePolicy` (plan §9.2, §13.6;
//! `FA-INV-05.by-reference-downgrade`).
//!
//! External documents retain canonical bytes by default (`RetainCanonicalBytes`,
//! `FA-INV-05.external-retained`). A book may explicitly weaken that posture to
//! `ByReferenceOnly` only through a dual-controlled, Human-attested
//! `PolicyControl` entry (`SchemaChange` kind
//! [`SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY`], body
//! `fa:external-evidence-policy:v1`) citing a verified authority document with
//! complete custody and naming an accepting Human principal (`accepted_by`) who
//! either prepared or approved the activation.
//!
//! Each generation is stored at target-derived slot
//! [`external_evidence_policy_slot_vid`] alongside its atomic idempotency
//! outcome claim. Bounded point reads (`0, 1, …` through the first absent slot)
//! serve both historical `known_at` reads and in-transaction SSI witnessing:
//! - `add_document_by_reference` witnesses the active policy inside its write
//!   transaction and refuses (`FA-REF-212`) unless `ByReferenceOnly` is active;
//! - certificate issuance and replay read the historical policy chain at
//!   `known_at` and downgrade every dependent certificate whose closure cites an
//!   external document governed by `ByReferenceOnly` to
//!   `VerifiableIfArtifactsSupplied`.

use fa_model::symbols::{label, property};
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, DecodeError, EntryClass, EntryOrigin, EntryPayload,
    Erasable, Id128, Oid, Reader, Writer, domain_digest, entry_mirrors,
};
use fa_policy::{Approval, Capability, Intent, Party, Profile};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::custody::witness_custody;
use crate::evidence::{document_vid, drift, hex, verify_row};
use crate::genesis::BookContext;
use crate::policy::{
    authorize_approvals, capability_admitted, capability_witness, epoch_witness, refusal, steward,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::same_props;

/// `SchemaChange.kind` of a book-level `ExternalEvidencePolicy` generation
/// (kinds 1–29 are already allocated).
pub const SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY: u16 = 30;

/// Domain string for [`ExternalEvidencePolicyRecord::policy_digest`].
pub const EXTERNAL_EVIDENCE_POLICY_DOMAIN: &[u8] = b"fa:external-evidence-policy:v1";

/// Wire format version for [`ExternalEvidencePolicyRecord`].
pub const EXTERNAL_EVIDENCE_POLICY_VERSION: u16 = 1;

/// Bounded policy generation chain depth per book.
pub const MAX_EXTERNAL_EVIDENCE_POLICY_GENERATIONS: u32 = 64;

/// Maximum UTF-8 byte length of the policy justification text.
pub const MAX_JUSTIFICATION_BYTES: usize = 512;

const CITE: &str = "plan §9.2, §13.6; FA-INV-05.by-reference-downgrade (external documents retain canonical bytes by default; ByReferenceOnly is an explicit dual-controlled attested weakening)";

/// How a book governs `Storage::External` documents (plan §9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEvidenceMode {
    /// Default posture (`FA-INV-05.external-retained`): external documents
    /// retain canonical bytes in the book's content-addressed blob store.
    RetainCanonicalBytes = 0,
    /// Explicit attested weakening (`FA-INV-05.by-reference-downgrade`):
    /// external documents may be stored by commitment/locator reference without
    /// local retained bytes, and every dependent certificate downgrades to
    /// `VerifiableIfArtifactsSupplied`.
    ByReferenceOnly = 1,
}

impl ExternalEvidenceMode {
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::RetainCanonicalBytes),
            1 => Some(Self::ByReferenceOnly),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RetainCanonicalBytes => "RetainCanonicalBytes",
            Self::ByReferenceOnly => "ByReferenceOnly",
        }
    }
}

/// Canonical body of one attested `ExternalEvidencePolicy` generation
/// (`fa:external-evidence-policy:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalEvidencePolicyRecord {
    pub book_id: Id128,
    pub mode: ExternalEvidenceMode,
    /// The Human principal explicitly accepting this policy posture.
    pub accepted_by: VId,
    /// Verified authority document recorded in this book (board resolution,
    /// engagement letter, or storage policy memo).
    pub authority_document: Oid,
    /// Concise non-empty rationale bound into the policy commitment.
    pub justification: String,
    /// Monotonic zero-based generation (`0, 1, …`).
    pub generation: u32,
}

impl ExternalEvidencePolicyRecord {
    #[must_use]
    pub fn new(
        book_id: Id128,
        mode: ExternalEvidenceMode,
        accepted_by: VId,
        authority_document: Oid,
        justification: impl Into<String>,
        generation: u32,
    ) -> Self {
        Self {
            book_id,
            mode,
            accepted_by,
            authority_document,
            justification: justification.into(),
            generation,
        }
    }

    /// Structural validation independent of chain state.
    pub fn validate(&self) -> Result<(), String> {
        if self.generation >= MAX_EXTERNAL_EVIDENCE_POLICY_GENERATIONS {
            return Err(format!(
                "generation {} exceeds maximum {}",
                self.generation,
                MAX_EXTERNAL_EVIDENCE_POLICY_GENERATIONS - 1
            ));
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
    pub fn check(&self, expected_generation: u32, prev: Option<&Self>) -> Result<(), String> {
        self.validate()?;
        if self.generation != expected_generation {
            return Err(format!(
                "expected external evidence policy generation {expected_generation}, got {}",
                self.generation
            ));
        }
        let prior_mode = prev.map_or(ExternalEvidenceMode::RetainCanonicalBytes, |p| p.mode);
        if prior_mode == self.mode {
            return Err(format!(
                "external evidence policy mode is already `{}`; activate a distinct transition",
                self.mode.as_str()
            ));
        }
        if let Some(prev) = prev
            && prev.book_id != self.book_id
        {
            return Err("external evidence policy generation names another book".into());
        }
        Ok(())
    }

    /// Deterministic canonical bytes (`fa:external-evidence-policy:v1`).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(EXTERNAL_EVIDENCE_POLICY_VERSION)
            .fixed(&self.book_id.0)
            .u8(self.mode.code())
            .u128(self.accepted_by.0)
            .fixed(&self.authority_document.0)
            .str(&self.justification)
            .u32(self.generation);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode an [`ExternalEvidencePolicyRecord`] from its canonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.u16("external_evidence_policy.version")? != EXTERNAL_EVIDENCE_POLICY_VERSION {
            return Err(r.invalid("external_evidence_policy.version"));
        }
        let book_id = Id128(r.fixed::<16>("external_evidence_policy.book_id")?);
        let mode_code = r.u8("external_evidence_policy.mode")?;
        let Some(mode) = ExternalEvidenceMode::from_code(mode_code) else {
            return Err(r.bad_tag("external_evidence_policy.mode", mode_code));
        };
        let accepted_by = VId(r.u128("external_evidence_policy.accepted_by")?);
        let authority_document = Oid(r.fixed::<32>("external_evidence_policy.authority_document")?);
        let justification = r
            .str(
                MAX_JUSTIFICATION_BYTES,
                "external_evidence_policy.justification",
            )?
            .to_string();
        let generation = r.u32("external_evidence_policy.generation")?;
        let record = Self {
            book_id,
            mode,
            accepted_by,
            authority_document,
            justification,
            generation,
        };
        if record.validate().is_err() {
            return Err(r.invalid("external_evidence_policy.record"));
        }
        r.finish()?;
        Ok(record)
    }

    /// Content-addressed policy digest
    /// (`H("fa:external-evidence-policy:v1" ‖ canonical_bytes)`).
    pub fn policy_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            EXTERNAL_EVIDENCE_POLICY_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }
}

/// Deterministic `VId` of the immutable `PolicyControl` entry recording
/// `book`'s external-evidence policy `generation`:
/// `H("fa:vid:external-evidence-policy:v1" ‖ book ‖ u32 generation)`.
#[must_use]
pub fn external_evidence_policy_slot_vid(book: Id128, generation: u32) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:external-evidence-policy:v1");
    h.update(&book.0);
    h.update(&generation.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Extract the [`ExternalEvidencePolicyRecord`] carried by `proposal`, if it is
/// an external-evidence policy activation control.
#[must_use]
pub fn record_of(proposal: &EntryPayload) -> Option<ExternalEvidencePolicyRecord> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            ExternalEvidencePolicyRecord::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

/// Build the `PolicyControl` proposal that activates `record`. Two independent
/// Human approvers bind its `proposal_digest()` before
/// [`activate_external_evidence_policy`] commits it.
pub fn external_evidence_policy_proposal(
    book: &BookContext,
    preparer: VId,
    record: &ExternalEvidencePolicyRecord,
    effective_date: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    let canonical_bytes = record.canonical_bytes()?;
    let digest = domain_digest(EXTERNAL_EVIDENCE_POLICY_DOMAIN, &[&canonical_bytes]);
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
            kind: SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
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

/// Request to activate an attested [`ExternalEvidencePolicyRecord`] under dual
/// control (plan §9.2, §14.3).
#[derive(Clone, Debug)]
pub struct ExternalEvidencePolicyActivationRequest {
    pub record: ExternalEvidencePolicyRecord,
    pub proposal: EntryPayload,
    pub capability: Capability,
    pub approvals: Vec<ApprovalRef>,
}

/// Outcome of [`activate_external_evidence_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalEvidencePolicyActivated {
    pub mode: ExternalEvidenceMode,
    pub generation: u32,
    pub policy_digest: [u8; 32],
    pub control_entry: VId,
    pub accepted_by: VId,
    pub recorded_at: CommitSeq,
    pub security_policy_epoch: u64,
    pub already_recorded: bool,
}

/// One journaled generation of a book's attested [`ExternalEvidencePolicyRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveExternalEvidencePolicy {
    pub record: ExternalEvidencePolicyRecord,
    pub policy_digest: [u8; 32],
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

fn corrupt(message: String) -> KernelError {
    KernelError::Corrupt(message)
}

/// Point-read the book's full external-evidence policy generation chain
/// (`0, 1, …`) through `read`, authenticating every control entry, mirror,
/// chain transition, and atomic outcome claim.
pub fn policy_chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<ActiveExternalEvidencePolicy>, KernelError> {
    let mut out = Vec::new();
    for generation in 0..MAX_EXTERNAL_EVIDENCE_POLICY_GENERATIONS {
        let vid = external_evidence_policy_slot_vid(book.book_id, generation);
        let Some(row) = read(vid)? else {
            break;
        };
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL) {
            return Err(corrupt(format!(
                "external evidence policy slot {:032x} is not a PolicyControl entry",
                vid.0
            )));
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if row.labels != vec![label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || !crate::outcome::verify_external_evidence_policy_recorded_at(db, &row, &entry, at)?
        {
            return Err(corrupt(format!(
                "external evidence policy control {:032x} failed mirror or outcome verification",
                vid.0
            )));
        }
        let Some(record) = record_of(&entry.proposal) else {
            return Err(corrupt(format!(
                "external evidence policy control {:032x} does not decode as fa:external-evidence-policy:v1",
                vid.0
            )));
        };
        let prev = out.last().map(|p: &ActiveExternalEvidencePolicy| &p.record);
        if record.book_id != book.book_id || record.check(generation, prev).is_err() {
            return Err(corrupt(format!(
                "external evidence policy control {:032x} violates chain invariants",
                vid.0
            )));
        }
        let policy_digest = record.policy_digest()?;
        out.push(ActiveExternalEvidencePolicy {
            record,
            policy_digest,
            control_entry: vid,
            recorded_at: row.created_at,
        });
    }
    Ok(out)
}

/// Full attested external-evidence policy chain as of historical `at`.
pub fn external_evidence_policy_chain_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<ActiveExternalEvidencePolicy>, KernelError> {
    policy_chain(db, book, at, |vid| Ok(db.vertex_at(vid, at)?))
}

/// Latest attested external-evidence policy as of historical `at` (`None` means
/// the default `RetainCanonicalBytes` posture).
pub fn external_evidence_policy_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Option<ActiveExternalEvidencePolicy>, KernelError> {
    Ok(external_evidence_policy_chain_at(db, book, at)?
        .into_iter()
        .last())
}

/// Latest attested external-evidence policy at current frontier (`None` means
/// the default `RetainCanonicalBytes` posture).
pub fn external_evidence_policy<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<Option<ActiveExternalEvidencePolicy>, KernelError> {
    external_evidence_policy_at(db, book, db.frontier()?)
}

/// Latest attested external-evidence policy point-read inside `txn` (every
/// probed slot, including the trailing absent slot, becomes an SSI witness so a
/// concurrent policy transition conflicts via first-committer-wins).
pub(crate) fn external_evidence_policy_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
) -> Result<Option<ActiveExternalEvidencePolicy>, KernelError> {
    let at = db.frontier()?;
    let chain = policy_chain(db, book, at, |vid| Ok(txn.vertex(db, vid)?))?;
    Ok(chain.into_iter().last())
}

/// Return the governing `ByReferenceOnly` policy for an external document
/// recorded at `doc_created_at` when evaluated at `known_at`, if either:
/// - the active policy at `known_at` is `ByReferenceOnly`, or
/// - the active policy at `doc_created_at` was `ByReferenceOnly` (restoring
///   `RetainCanonicalBytes` later never retroactively guarantees bytes for an
///   external document admitted under `ByReferenceOnly`).
#[must_use]
pub fn by_reference_policy_governing_at(
    chain: &[ActiveExternalEvidencePolicy],
    doc_created_at: CommitSeq,
    known_at: CommitSeq,
) -> Option<&ActiveExternalEvidencePolicy> {
    let at_known = chain
        .iter()
        .rev()
        .find(|policy| policy.recorded_at <= known_at);
    if let Some(policy) = at_known
        && policy.record.mode == ExternalEvidenceMode::ByReferenceOnly
    {
        return Some(policy);
    }
    let at_intake = chain
        .iter()
        .rev()
        .find(|policy| policy.recorded_at <= doc_created_at);
    if let Some(policy) = at_intake
        && policy.record.mode == ExternalEvidenceMode::ByReferenceOnly
    {
        return Some(policy);
    }
    None
}

fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    req: &ExternalEvidencePolicyActivationRequest,
    proposal_digest: &[u8; 32],
    policy_digest: [u8; 32],
) -> Outcome<ExternalEvidencePolicyActivated> {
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
                "external evidence policy generation {} is already recorded at {:032x} with different content",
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
        || !crate::outcome::verify_external_evidence_policy_recorded(db, row, &stored)?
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
                    "a sealed field cannot be opened to compare the external evidence policy retry",
                    "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                    "resubmit the original prepared activation proposal bytes",
                )));
            }
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        }
    }
    let epoch = crate::policy::security_policy_epoch_at(db, row.created_at)?;
    Ok(Ok(ExternalEvidencePolicyActivated {
        mode: record.mode,
        generation: record.generation,
        policy_digest,
        control_entry: row.vid,
        accepted_by: record.accepted_by,
        recorded_at: row.created_at,
        security_policy_epoch: epoch,
        already_recorded: true,
    }))
}

/// Activate a book-level [`ExternalEvidencePolicyRecord`] under dual control
/// (plan §9.2, §14.3; `FA-INV-05.by-reference-downgrade`).
///
/// Enforces:
/// 1. Human capability holding `Op::RuleChange` before any storage read
///    (doctrine 8; Agents and System profiles can never weaken retention);
/// 2. Dual control via `sod_policy.toml#policy-activate` (two independent Human
///    approvers excluding the preparer, honoring `session_lineage` and
///    `model_family`);
/// 3. `accepted_by` must be the Human preparer or one of the Human approvers
///    attesting the activation;
/// 4. Verified authority document with complete custody chain inside `WriteTxn`;
/// 5. Strict sequential generation and real mode transition, committed
///    atomically with its outcome claim.
pub async fn activate_external_evidence_policy<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ExternalEvidencePolicyActivationRequest,
) -> Outcome<ExternalEvidencePolicyActivated> {
    if let Err(why) = req.record.validate() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("external evidence policy is invalid: {why}"),
            CITE,
            "supply a valid mode, non-empty trimmed justification, authority document, and bounded generation",
        )));
    }
    if req.record.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the external evidence policy names another book",
            "plan §2.2",
            "set record.book_id to this book's book_id",
        )));
    }
    let expected_bytes = req.record.canonical_bytes()?;
    let expected_digest = domain_digest(EXTERNAL_EVIDENCE_POLICY_DOMAIN, &[&expected_bytes]);
    let proposal = &req.proposal;
    let valid_proposal = match (&proposal.control, &proposal.origin, proposal.validate()) {
        (
            Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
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
            "external evidence policy activation requires a valid PolicyControl proposal matching the ExternalEvidencePolicyRecord",
            CITE,
            "build the proposal with fa_journal::external_evidence_policy_proposal",
        )));
    }
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the external evidence policy activation names another book or a branch",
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
                "{} capability cannot activate an external evidence policy; only a Human principal holding `rule_change` may attest external evidence retention policy changes",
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

    let evidence_policy =
        EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let proposal_digest = proposal.proposal_digest()?;
    let slot_vid = external_evidence_policy_slot_vid(book.book_id, req.record.generation);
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
        return recorded_or_conflict(db, book, &row, &req, &proposal_digest, expected_digest);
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

    // `accepted_by` must be an attesting Human participant in this dual-control
    // ceremony (either the Human preparer or one of the verified Human approvers).
    let mut attested_by_participant = req.record.accepted_by == proposal.principal_ref;
    if !attested_by_participant {
        for cited in &req.approvals {
            let Some(row) = txn.vertex(db, cited.approval_vid)? else {
                continue;
            };
            if let Some(CanonicalScalar::Bytes(b)) = crate::rows::prop(&row, property::FA_PAYLOAD) {
                let (approval, _) = Approval::decode_record(b.as_slice())
                    .map_err(|e| KernelError::Model(e.into()))?;
                if approval.principal == req.record.accepted_by {
                    attested_by_participant = true;
                    break;
                }
            }
        }
    }
    if !attested_by_participant {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "accepted_by principal {:032x} did not prepare or approve this external evidence policy activation",
                req.record.accepted_by.0
            ),
            CITE,
            "set accepted_by to the Human preparer or one of the approving Human principals",
        )));
    }

    // Witness the authority document and its complete custody chain.
    let Some(authority_row) = txn.vertex(db, document_vid(&req.record.authority_document))? else {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::EVIDENCE_UNKNOWN,
            exit::REFUSAL,
            format!(
                "the external evidence policy's authority, document {}, is not in this book",
                hex(&req.record.authority_document.0)
            ),
            CITE,
            "record the authority document in this book first and cite its oid",
        )));
    };
    if let Err(why) = verify_row(&authority_row, &evidence_policy) {
        txn.abort();
        return Ok(Err(drift(&req.record.authority_document, &why)));
    }
    if let Err(r) = witness_custody(&txn, db, &evidence_policy, &req.record.authority_document)? {
        txn.abort();
        return Ok(Err(r));
    }

    // Witness the existing policy chain so generation continuity and mode
    // transitions are enforced atomically under SSI.
    let existing = policy_chain(db, book, at, |vid| Ok(txn.vertex(db, vid)?))?;
    let expected_generation = u32::try_from(existing.len()).unwrap_or(u32::MAX);
    if let Err(why) = req
        .record
        .check(expected_generation, existing.last().map(|p| &p.record))
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("external evidence policy transition refused: {why}"),
            CITE,
            format!(
                "activate generation {expected_generation} with a mode distinct from the current policy"
            ),
        )));
    }

    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mut batch = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
    batch.create_vertex(slot_vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_external_evidence_policy_control(&mut batch, &entry, slot_vid)?;
    if let Err(e) = txn.write(db, batch) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(ExternalEvidencePolicyActivated {
            mode: req.record.mode,
            generation: req.record.generation,
            policy_digest: expected_digest,
            control_entry: slot_vid,
            accepted_by: req.record.accepted_by,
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
            "a concurrent commit invalidated a witness this external evidence policy activation read",
            "FG-LAW-FCW-01 (first committer wins)",
            "re-read the book's policy epoch and external evidence policy chain and retry",
        ))),
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(slot_vid)? {
            Some(row) => {
                recorded_or_conflict(db, book, &row, &req, &proposal_digest, expected_digest)
            }
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(mode: ExternalEvidenceMode, generation: u32) -> ExternalEvidencePolicyRecord {
        ExternalEvidencePolicyRecord::new(
            Id128([0x42; 16]),
            mode,
            VId(101),
            Oid([0x77; 32]),
            "Board resolution 2026-14 authorizes external document references for archival S3 store",
            generation,
        )
    }

    #[test]
    fn canonical_round_trip_and_digest_are_deterministic() {
        let rec = sample(ExternalEvidenceMode::ByReferenceOnly, 0);
        rec.check(0, None).expect("gen 0 ByReferenceOnly valid");
        let bytes = rec.canonical_bytes().unwrap();
        let decoded = ExternalEvidencePolicyRecord::decode(&bytes).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(
            decoded.policy_digest().unwrap(),
            rec.policy_digest().unwrap()
        );
    }

    #[test]
    fn chain_rejects_noop_transitions_bad_tags_and_control_chars() {
        // Generation 0 cannot redundantly activate the default mode.
        let noop0 = sample(ExternalEvidenceMode::RetainCanonicalBytes, 0);
        assert!(noop0.check(0, None).is_err());

        // Generation 1 must transition away from ByReferenceOnly.
        let gen0 = sample(ExternalEvidenceMode::ByReferenceOnly, 0);
        let dup1 = sample(ExternalEvidenceMode::ByReferenceOnly, 1);
        assert!(dup1.check(1, Some(&gen0)).is_err());
        let restore1 = sample(ExternalEvidenceMode::RetainCanonicalBytes, 1);
        restore1.check(1, Some(&gen0)).expect("restore valid");

        // Control characters or untrimmed justification are refused.
        let mut bad = sample(ExternalEvidenceMode::ByReferenceOnly, 0);
        bad.justification = " leading space".into();
        assert!(bad.validate().is_err());
        bad.justification = "line1\nline2".into();
        assert!(bad.validate().is_err());

        // Unknown mode tag in wire bytes is refused.
        let mut wire = gen0.canonical_bytes().unwrap();
        wire[18] = 9; // version(2) + book_id(16) -> mode byte
        assert!(ExternalEvidencePolicyRecord::decode(&wire).is_err());
    }

    #[test]
    fn governing_policy_retains_downgrade_for_documents_admitted_under_by_reference() {
        let gen0 = ActiveExternalEvidencePolicy {
            record: sample(ExternalEvidenceMode::ByReferenceOnly, 0),
            policy_digest: [1; 32],
            control_entry: VId(1),
            recorded_at: CommitSeq(10),
        };
        let gen1 = ActiveExternalEvidencePolicy {
            record: sample(ExternalEvidenceMode::RetainCanonicalBytes, 1),
            policy_digest: [2; 32],
            control_entry: VId(2),
            recorded_at: CommitSeq(30),
        };
        let chain = vec![gen0.clone(), gen1];

        // Before gen0: RetainCanonicalBytes.
        assert!(by_reference_policy_governing_at(&chain, CommitSeq(5), CommitSeq(8)).is_none());
        // While gen0 active at known_at=20: even pre-existing external doc is governed.
        assert_eq!(
            by_reference_policy_governing_at(&chain, CommitSeq(5), CommitSeq(20)),
            Some(&gen0)
        );
        // After restoring RetainCanonicalBytes at seq 30:
        // - doc admitted during ByReferenceOnly (seq 15) STILL downgrades at seq 40!
        assert_eq!(
            by_reference_policy_governing_at(&chain, CommitSeq(15), CommitSeq(40)),
            Some(&gen0)
        );
        // - doc admitted after restoration (seq 35) stays Full at seq 40!
        assert!(by_reference_policy_governing_at(&chain, CommitSeq(35), CommitSeq(40)).is_none());
    }
}
