//! Principal signing keys in the journal (plan §14.5 non-repudiation,
//! Appendix A `TrustAnchorSet`, bead fa-kae).
//!
//! Each generation of a principal's key chain is one PolicyControl record
//! (`SchemaChange` kind [`SCHEMA_CHANGE_PRINCIPAL_KEY`], body
//! `fa:principal-key:v1`) at the target-derived identity
//! [`principal_key_vid`], so the kernel reads a principal's current key by
//! point reads: generation 0, 1, … until the first absent one. Those reads
//! are the transaction's witnesses, so a concurrent rotation invalidates an
//! approval or a registration (first committer wins). Generation `g` is
//! valid from its recorded sequence until generation `g + 1`'s.
//!
//! The rules of a generation (possession proof, endorsement by the current
//! key, chain order) are fa-policy's [`PrincipalKey::check`]; this module
//! journals what passes them. Verification is the caller's
//! [`SignatureVerifier`]: the kernel cannot import the evidence layer that
//! owns the Ed25519 implementation.

use fa_model::symbols::{label, relation};
use fa_model::{
    ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, entry_mirrors,
};
use fa_policy::principal_key::{
    KeyError, MAX_KEY_GENERATIONS, PrincipalKeyRetirement, attestation_message,
};
use fa_policy::{Capability, Intent, Op};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::same_props;

// A caller builds these to register a key and sign an approval.
pub use fa_policy::Approval;
pub use fa_policy::principal_key::{
    PrincipalKey, PrincipalSignature, PrincipalSigner, SCHEME_ED25519, SignatureVerifier,
    approval_message,
};

/// `SchemaChange.kind` of a principal-key generation (kinds 1–23 are
/// taken).
pub const SCHEMA_CHANGE_PRINCIPAL_KEY: u16 = 24;
/// `SchemaChange.kind` of a signed retirement of an active generation.
pub const SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT: u16 = 27;

const CITE: &str = "plan §14.5 (non-repudiation) and Appendix A TrustAnchorSet (bead fa-kae)";

/// `vid(key generation) = H("fa:vid:principal-key:v1" ‖ book ‖ principal ‖
/// u32 generation)`: one record per generation, found by a point read.
#[must_use]
pub fn principal_key_vid(book: Id128, principal: VId, generation: u32) -> VId {
    key_slot(b"fa:vid:principal-key:v1", book, principal, generation)
}

/// The immutable retirement slot separately witnesses the end of a generation.
#[must_use]
pub fn principal_key_retirement_vid(book: Id128, principal: VId, generation: u32) -> VId {
    key_slot(
        b"fa:vid:principal-key-retirement:v1",
        book,
        principal,
        generation,
    )
}

fn key_slot(domain: &[u8], book: Id128, principal: VId, generation: u32) -> VId {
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

/// The identity of every generation `principal`'s chain may hold, from
/// generation 0 to the chain bound.
#[must_use]
pub fn chain_vids(book: Id128, principal: VId) -> Vec<VId> {
    (0..MAX_KEY_GENERATIONS)
        .map(|generation| principal_key_vid(book, principal, generation))
        .collect()
}

/// The principal whose key signed the stored approval `record`, or `None`
/// for an unsigned record.
pub fn approval_signer(record: &[u8]) -> Result<Option<VId>, KernelError> {
    let (approval, signature) =
        Approval::decode_record(record).map_err(|e| KernelError::Model(e.into()))?;
    Ok(signature.map(|_| approval.principal))
}

/// One journaled generation of a principal's key chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyGeneration {
    pub key: PrincipalKey,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

/// The key a principal-key control carries, if `proposal` is one.
#[must_use]
pub fn key_of(proposal: &EntryPayload) -> Option<PrincipalKey> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            PrincipalKey::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

pub(crate) fn retirement_of(proposal: &EntryPayload) -> Option<PrincipalKeyRetirement> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            PrincipalKeyRetirement::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

/// The generation's retirement, authenticated by its immutable journal
/// record and atomic outcome. Transaction callers witness the exact slot,
/// including its absence, so signing and retirement cannot race past it.
pub(crate) fn retirement_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    generation: &KeyGeneration,
    read: impl FnOnce(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<CommitSeq>, KernelError> {
    let key = &generation.key;
    let vid = principal_key_retirement_vid(key.book_id, key.principal, key.generation);
    let Some(row) = read(vid)? else {
        return Ok(None);
    };
    if row.labels != [label::ENTRY]
        || !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL)
    {
        return Err(corrupt(format!(
            "principal key retirement slot {:032x} does not hold a PolicyControl entry",
            vid.0
        )));
    }
    let (entry, seq) = crate::post::entry_of(&row)?;
    let authentic_target = retirement_of(&entry.proposal).is_some_and(|retirement| {
        retirement.book_id == key.book_id
            && retirement.principal == key.principal
            && retirement.generation == key.generation
            && retirement.key_id == key.key_id()
    });
    if !authentic_target
        || seq <= generation.recorded_at
        || !same_props(&row.props, &entry_mirrors(&entry)?)
        || !crate::outcome::verify_principal_key_recorded(db, &row, &entry)?
    {
        return Err(corrupt(format!(
            "principal key retirement {:032x} is not the authentic retirement of generation {}",
            vid.0, key.generation
        )));
    }
    Ok(Some(seq))
}

fn corrupt(what: String) -> KernelError {
    KernelError::Corrupt(what)
}

/// A principal's chain, generation 0 first, read through `read` (a point
/// read of the database or of a transaction, which records the witness).
/// Each identity is the dedicated principal-key-generation domain, never
/// the user-key Entry domain; this writer only stores inline key controls.
/// An unchanged creation row binds the admitted key and its original
/// recording sequence: native `created_at` alone is only a version start.
pub(crate) fn chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<KeyGeneration>, KernelError> {
    let mut out = Vec::new();
    for generation in 0..MAX_KEY_GENERATIONS {
        let vid = principal_key_vid(book.book_id, principal, generation);
        let Some(row) = read(vid)? else {
            break;
        };
        if !crate::outcome::original(db, &row)? {
            return Err(corrupt(format!(
                "principal key record {:032x} is not its immutable creation record",
                vid.0
            )));
        }
        let (entry, recorded_at) = crate::post::entry_of(&row)?;
        let key = key_of(&entry.proposal).ok_or_else(|| {
            corrupt(format!(
                "principal key record {:032x} carries no principal key",
                vid.0
            ))
        })?;
        if key.book_id != book.book_id
            || key.principal != principal
            || key.generation != generation
            || entry.proposal.principal_ref != principal
        {
            return Err(corrupt(format!(
                "principal key record {:032x} is not generation {generation} of its principal",
                vid.0
            )));
        }
        out.push(KeyGeneration {
            key,
            control_entry: vid,
            recorded_at,
        });
    }
    Ok(out)
}

/// Compute `signed` over an approval's `digest`, and what the key that gave
/// it rests on: the registration of its generation in `chain` and of every
/// one before it. A generation written past the kernel can name any key; only
/// the key before it can have endorsed that one.
pub(crate) fn check_approval_signature(
    chain: &[KeyGeneration],
    signed: &PrincipalSignature,
    digest: &[u8; 32],
    signatures: &dyn SignatureVerifier,
) -> Result<(), KeyError> {
    let mut previous = None;
    for (generation, held) in (0..).zip(chain) {
        let key = &held.key;
        key.check(generation, previous, signatures)?;
        if generation == signed.generation {
            return signed.check(digest, generation, &key.public_key, signatures);
        }
        previous = Some(&key.public_key);
    }
    Err(KeyError::NoKey)
}

/// `principal`'s key chain as the journal records it, generation 0 first.
pub fn read_principal_keys<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Result<Vec<KeyGeneration>, KernelError> {
    chain(db, book, principal, |vid| Ok(db.vertex(vid)?))
}

/// Look up the approval signing key after admitting the caller's authority.
/// A principal with no registered key cannot approve (fa-z46b), and a retired
/// generation cannot sign, so either is refused before a caller prepares a
/// signature.
pub fn active_approval_signing_key<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Outcome<KeyGeneration> {
    let current = read_principal_keys(db, book, principal)?.pop();
    let Some(key) = current else {
        return Ok(Err(key_refusal(&KeyError::NoKey, true)));
    };
    if retirement_at(db, &key, |vid| Ok(db.vertex(vid)?))?.is_some() {
        return Ok(Err(key_refusal(&KeyError::Retired, true)));
    }
    Ok(Ok(key))
}

/// The signature `principal`'s attestation of `signed_digest` carries,
/// with its key chain read through `read` (the attestation transaction's
/// point reads, so a concurrent rotation conflicts):
/// - no registered key and no signer: `None`, an attestation by capability
///   alone, as before keys existed;
/// - a registered key: `signer` must hold the current generation's key, and
///   signs [`fa_policy::principal_key::attestation_message`] of the digest;
/// - otherwise FA-REF-206.
pub(crate) fn attestation_signature<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    signed_digest: &[u8; 32],
    signer: Option<&dyn PrincipalSigner>,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Result<Option<PrincipalSignature>, Refusal>, KernelError> {
    let chain = chain(db, book, principal, &mut read)?;
    let refuse = |why: String| Ok(Err(attestation_refusal(why)));
    if let Some(current) = chain.last()
        && retirement_at(db, current, &mut read)?.is_some()
    {
        return Ok(Err(retired_refusal(
            code::ATTESTATION_SIGNATURE,
            exit::SAFETY,
        )));
    }
    match (chain.last(), signer) {
        (None, None) => Ok(Ok(None)),
        (None, Some(_)) => refuse(
            "the attesting principal has no registered signing key, so a signature has nothing to verify against"
                .to_string(),
        ),
        (Some(current), None) => refuse(format!(
            "the attesting principal has a registered signing key (generation {}), so its attestation must be signed",
            current.key.generation
        )),
        (Some(current), Some(signer)) => {
            if signer.public_key() != current.key.public_key {
                return refuse(format!(
                    "the signing key is not the attesting principal's current key, generation {} ({})",
                    current.key.generation,
                    hex(&current.key.key_id())
                ));
            }
            Ok(Ok(Some(PrincipalSignature {
                scheme: SCHEME_ED25519,
                generation: current.key.generation,
                key_id: current.key.key_id(),
                bytes: signer.sign_ed25519(&attestation_message(signed_digest)),
            })))
        }
    }
}

fn attestation_refusal(why: String) -> Refusal {
    Refusal::new(
        code::ATTESTATION_SIGNATURE,
        exit::SAFETY,
        why,
        CITE,
        ATTESTATION_SIGNATURE_FIX,
    )
}

/// FA-REF-206's fix: every attestation verb that takes `--sign-key`.
const ATTESTATION_SIGNATURE_FIX: &str = "attest with --sign-key <the principal's current key file> (fa document attest review|confirmed|represented|manual|register-equals, fa assert-balance, fa exhibit mark, fa bank reconcile), never routed through fad; a principal with no registered key attests without --sign-key";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// FA-REF-205's fix for an approver that has a key: every approval verb
/// that takes `--sign-key`. Each carries a placeholder, so no surface offers
/// a bare `fa allocate approve` as the command to run.
const APPROVAL_SIGNATURE_FIX: &str = "approve with --sign-key <the principal's current key file> (fa approve --proposal <digest>, --proposals <digests> or --review <review>, fa allocate approve --review <review>, fa settle approve --review <review>)";

/// FA-REF-205's fix for an approver that has no key (fa-z46b). The kernel
/// can tell keys apart, not people, and says so.
const APPROVAL_KEY_FIX: &str = "as the approver, run fa principal key new --out <new key file>, then fa principal key add --sign-key <new key file> --as <approver>, then approve with --sign-key <new key file>. Each approver keeps their own key file: distinct keys do not prove distinct people";

/// The refusal for a key or signature `error` under `code`.
pub(crate) fn key_refusal(error: &KeyError, signature: bool) -> Refusal {
    if matches!(error, KeyError::Retired) {
        return if signature {
            retired_refusal(code::APPROVAL_SIGNATURE, exit::SAFETY)
        } else {
            retired_refusal(code::PRINCIPAL_KEY, exit::USAGE)
        };
    }
    if signature {
        let fix = if matches!(error, KeyError::NoKey) {
            APPROVAL_KEY_FIX
        } else {
            APPROVAL_SIGNATURE_FIX
        };
        Refusal::new(
            code::APPROVAL_SIGNATURE,
            exit::SAFETY,
            error.to_string(),
            CITE,
            fix,
        )
    } else {
        Refusal::new(
            code::PRINCIPAL_KEY,
            exit::USAGE,
            error.to_string(),
            CITE,
            "register as the principal itself with --sign-key <new key file>, adding --endorse-key <current key file> to rotate an existing key",
        )
    }
}

fn retired_refusal(code: &'static str, exit: u8) -> Refusal {
    Refusal::new(
        code,
        exit,
        KeyError::Retired.to_string(),
        CITE,
        "use an active authorized principal; a retired chain cannot be extended by ordinary rotation",
    )
}

/// Register one generation of a principal's key chain.
#[derive(Clone, Debug)]
pub struct PrincipalKeyRequest {
    /// The principal's own capability; it must hold `approve`.
    pub capability: Capability,
    pub key: PrincipalKey,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    /// What checks the generation's possession proof and endorsement.
    pub verifier: &'static dyn SignatureVerifier,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyControlRecorded {
    pub control_entry: VId,
    pub generation: u32,
    pub key_id: [u8; 32],
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

pub type KeyRegistered = KeyControlRecorded;

/// Retire the active key generation with a signature from that key.
#[derive(Clone, Debug)]
pub struct PrincipalKeyRetirementRequest {
    pub capability: Capability,
    pub retirement: PrincipalKeyRetirement,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    pub verifier: &'static dyn SignatureVerifier,
}

#[derive(Clone, Copy)]
enum SignedKeyChange<'a> {
    Register(&'a PrincipalKey),
    Retire(&'a PrincipalKeyRetirement),
}

struct KeyWrite<'a> {
    capability: Capability,
    change: SignedKeyChange<'a>,
    effective_date: DateDay,
    idempotency_key: Vec<u8>,
    description: Erasable<String>,
    verifier: &'static dyn SignatureVerifier,
}

/// Journal the next generation of the capability holder's key chain (plan
/// §14.5, fa-kae): a PolicyControl entry at [`principal_key_vid`], in one
/// commit. Only the principal itself registers, holding `approve` (the op
/// its key signs). The generation must be the chain's next, carry the new
/// key's possession proof and, after the first, the current key's
/// endorsement; the chain is read with point witnesses, so a concurrent
/// registration of the same generation loses. A key another principal ever
/// registered is refused (FA-REF-204, fa-gf54), once the caller has proved
/// it holds the key.
pub async fn register_principal_key<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PrincipalKeyRequest,
) -> Outcome<KeyRegistered> {
    write_key_control(
        db,
        ctx,
        book,
        KeyWrite {
            capability: req.capability,
            change: SignedKeyChange::Register(&req.key),
            effective_date: req.effective_date,
            idempotency_key: req.idempotency_key,
            description: req.description,
            verifier: req.verifier,
        },
    )
    .await
}

/// End a generation with one immutable PolicyControl and its outcome claim.
/// The caller's authority, active generation, retirement slot and unused
/// outcome are witnessed in the same transaction as the write.
pub async fn retire_principal_key<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PrincipalKeyRetirementRequest,
) -> Outcome<KeyControlRecorded> {
    write_key_control(
        db,
        ctx,
        book,
        KeyWrite {
            capability: req.capability,
            change: SignedKeyChange::Retire(&req.retirement),
            effective_date: req.effective_date,
            idempotency_key: req.idempotency_key,
            description: req.description,
            verifier: req.verifier,
        },
    )
    .await
}

async fn write_key_control<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: KeyWrite<'_>,
) -> Outcome<KeyControlRecorded> {
    let (target_book, principal, generation, key_id, kind) = match req.change {
        SignedKeyChange::Register(key) => (
            key.book_id,
            key.principal,
            key.generation,
            key.key_id(),
            SCHEMA_CHANGE_PRINCIPAL_KEY,
        ),
        SignedKeyChange::Retire(retirement) => (
            retirement.book_id,
            retirement.principal,
            retirement.generation,
            retirement.key_id,
            SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
        ),
    };
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal,
            trunk: true,
            op: Op::Approve,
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
    let is_retirement = kind == SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT;
    if target_book != book.book_id {
        return Ok(Err(Refusal::new(
            code::PRINCIPAL_KEY,
            exit::USAGE,
            "the signed key-control statement names another book",
            CITE,
            "apply the key control in the book it was signed for",
        )));
    }
    let canonical_bytes = match req.change {
        SignedKeyChange::Register(key) => key.canonical_bytes(),
        SignedKeyChange::Retire(retirement) => retirement.canonical_bytes(),
    }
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
            kind,
            canonical_bytes,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: req.idempotency_key,
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::PRINCIPAL_KEY,
            spec_body_digest: key_id,
        },
        principal_ref: principal,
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
            "the key control is not a valid PolicyControl entry (a non-empty idempotency key is required)",
            CITE,
            "supply a non-empty --key",
        )));
    }
    let vid = if is_retirement {
        principal_key_retirement_vid(book.book_id, principal, generation)
    } else {
        principal_key_vid(book.book_id, principal, generation)
    };
    let entry = proposal.seal(Vec::new(), None)?;
    let receipt = |recorded_at, already_recorded| KeyControlRecorded {
        control_entry: vid,
        generation,
        key_id,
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
    let current = chain(db, book, principal, |v| Ok(txn.vertex(db, v)?))?;
    if let Some(generation) = current.last()
        && retirement_at(db, generation, |vid| Ok(txn.vertex(db, vid)?))?.is_some()
    {
        txn.abort();
        return Ok(Err(key_refusal(&KeyError::Retired, false)));
    }
    let verified = match req.change {
        SignedKeyChange::Register(key) => {
            let generations = u32::try_from(current.len())
                .map_err(|_| corrupt("a principal key chain beyond u32".into()))?;
            key.check(
                generations,
                current.last().map(|g| &g.key.public_key),
                req.verifier,
            )
        }
        SignedKeyChange::Retire(retirement) => {
            let Some(active) = current.last() else {
                txn.abort();
                return Ok(Err(retirement_refusal(
                    "the principal has no active key to retire",
                )));
            };
            retirement.check(&active.key, req.verifier)
        }
    };
    if let Err(error) = verified {
        txn.abort();
        return Ok(Err(if is_retirement {
            retirement_refusal(error.to_string())
        } else {
            key_refusal(&error, false)
        }));
    }
    if !is_retirement && registered_by_another(db, principal, &key_id)? {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::PRINCIPAL_KEY,
            exit::USAGE,
            "another principal of this book has registered this key, now or before a rotation; two principals with one key are one signer",
            CITE,
            "give this principal a key of its own: fa principal key new --out <new key file>, then fa principal key add --as <principal> --sign-key <new key file>, adding --endorse-key <its current key file> if it has a key",
        )));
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
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_principal_key_control(&mut batch, &entry, vid)?;
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(receipt(seq, false))),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a concurrent commit invalidated the key-control witness: {detail}"),
                "FG-LAW-FCW-01 (first committer wins)",
                "retry the signed key control against the new frontier",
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

/// Whether a principal other than `principal` ever registered `key_id`.
/// Keys have no index, so this reads the whole book, which a rare control
/// can afford. The read is no transaction witness: approvals decide the same
/// question again from both chains (`fa_policy::sod::independent_signing_keys`).
fn registered_by_another<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    principal: VId,
    key_id: &[u8; 32],
) -> Result<bool, KernelError> {
    let head = db.frontier()?;
    for row in crate::op_witness::vertices(db)? {
        if row.labels != [label::ENTRY]
            || !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL)
        {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, head)?;
        if key_of(&entry.proposal)
            .is_some_and(|key| key.principal != principal && key.key_id() == *key_id)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn retirement_refusal(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::PRINCIPAL_KEY,
        exit::USAGE,
        message,
        CITE,
        "submit a retirement signed by the principal's current key in this book",
    )
}

/// The same signed control, principal and idempotency key recover the
/// original outcome recorded in this slot.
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
                "key-control slot {:032x} already holds a different request",
                row.vid.0
            ),
            CITE,
            "retry the original signed request with its original idempotency key",
        )
    };
    if !crate::entry_storage::has_class_mirror(row, EntryClass::POLICY_CONTROL) {
        return Ok(Err(conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    let recorded_at = row.created_at;
    let same = stored.proposal.control == requested.proposal.control
        && stored.proposal.book_id == book.book_id
        && stored.proposal.principal_ref == requested.proposal.principal_ref
        && stored.proposal.idempotency_key == requested.proposal.idempotency_key
        && stored.proposal.origin == requested.proposal.origin
        && row.labels == vec![label::ENTRY]
        && same_props(&row.props, &entry_mirrors(&stored)?)
        && crate::outcome::verify_principal_key_recorded(db, row, &stored)?;
    if same {
        Ok(Ok(recorded_at))
    } else {
        Ok(Err(conflict()))
    }
}
