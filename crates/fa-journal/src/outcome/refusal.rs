//! Durable refusal outcomes at the common idempotency key (plan §5.9,
//! FA-INV-09.intent-outcome, bead fa-nl7).
//!
//! When an authorized posting intent fails a deterministic accounting or policy
//! law registered as `durable_outcome = true` in `registries/refusal_catalog.toml`,
//! the caller may record that immutable refusal in a separate authorized
//! publication at `vid(IntentOutcome) = H("fa:vid:intent-outcome:v1" ‖ book ‖
//! principal ‖ key)`.
//!
//! Security & immutability laws enforced here:
//! - Authorization precedes outcome lookup and any disclosure.
//! - Non-durable failures (unauthenticated, revoked, expired, Agent-trunk,
//!   conflict, usage, verification, foundation, environment, feature-absent)
//!   are never published as durable outcomes.
//! - A refusal publication never overwrites an existing committed or refused
//!   winner (first-committer-wins on the key-derived vertex).
//! - An identical retry returns the recorded refusal without another write; a
//!   differing request on the same key conflicts (`FA-REF-032`, exit 6) without
//!   disclosing the stored refusal.

use std::sync::OnceLock;

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{ApprovalRef, EntryPayload, Id128, Reader, Writer};
use fa_policy::{Capability, Intent, Op, Reach};
use fa_registry::refusal_catalog::RefusalCatalog;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

use super::{
    covered_class, decode, entry_outcome_vid, key_conflict, original, request_digest,
    require_unused_legacy_key,
};
use crate::genesis::BookContext;
use crate::post::{PostRequest, Posted};
use crate::refusal::{KernelError, Outcome, Refusal};
use crate::rows::{bytes, prop, scalar_bytes};

pub(super) const REFUSAL_MAGIC: &[u8; 19] = b"FA-REFUSAL-OUTCOME\0";
const REFUSAL_VERSION: u16 = 1;
const MAX_REFUSAL_TEXT_BYTES: usize = 1024;

/// A canonical, immutable refusal recorded at a key-derived `IntentOutcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableRefusal {
    pub book: Id128,
    pub principal: VId,
    pub request_digest: [u8; 32],
    pub refusal_code: String,
    pub exit: u8,
    pub message: String,
    pub cite: String,
    pub fix: String,
}

/// The outcome of [`post_recording_refusal`] / [`post_recording_refusal_with_crash`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostOutcome {
    Committed(Posted),
    Refused {
        refusal: Refusal,
        outcome: VId,
        recorded_at: CommitSeq,
        already_recorded: bool,
    },
}

fn static_catalog() -> Result<&'static RefusalCatalog, KernelError> {
    static CATALOG: OnceLock<Result<RefusalCatalog, String>> = OnceLock::new();
    CATALOG
        .get_or_init(|| RefusalCatalog::embedded().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| KernelError::Corrupt(format!("refusal catalog: {e}")))
}

fn bounded_utf8(text: &str) -> String {
    if text.len() <= MAX_REFUSAL_TEXT_BYTES {
        return text.to_string();
    }
    let mut end = MAX_REFUSAL_TEXT_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn validate_text(field: &str, text: &str) -> Result<(), KernelError> {
    if text.is_empty() || text.len() > MAX_REFUSAL_TEXT_BYTES {
        return Err(KernelError::Corrupt(format!(
            "durable refusal {field} length {} outside 1..={MAX_REFUSAL_TEXT_BYTES}",
            text.len()
        )));
    }
    Ok(())
}

impl DurableRefusal {
    fn from_refusal(
        book: Id128,
        principal: VId,
        request_digest: [u8; 32],
        refusal: &Refusal,
    ) -> Result<Self, KernelError> {
        let catalog = static_catalog()?;
        let Some(row) = catalog.by_code(refusal.code) else {
            return Err(KernelError::Corrupt(format!(
                "refusal `{}` is not registered in refusal_catalog.toml",
                refusal.code
            )));
        };
        if !row.durable_outcome || row.exit != refusal.exit {
            return Err(KernelError::Corrupt(format!(
                "refusal `{}` (exit {}) is not an admitted durable outcome",
                refusal.code, refusal.exit
            )));
        }
        let message = bounded_utf8(&refusal.message);
        let cite = bounded_utf8(&refusal.cite);
        let fix = bounded_utf8(&refusal.fix);
        validate_text("message", &message)?;
        validate_text("cite", &cite)?;
        validate_text("fix", &fix)?;
        Ok(Self {
            book,
            principal,
            request_digest,
            refusal_code: row.code.clone(),
            exit: row.exit,
            message,
            cite,
            fix,
        })
    }

    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate()?;
        let mut w = Writer::new();
        w.fixed(REFUSAL_MAGIC)
            .u16(REFUSAL_VERSION)
            .u16(0)
            .fixed(&self.book.0)
            .u128(self.principal.0)
            .fixed(&self.request_digest)
            .str(&self.refusal_code)
            .u8(self.exit)
            .str(&self.message)
            .str(&self.cite)
            .str(&self.fix);
        Ok(w.finish()?)
    }

    pub(crate) fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        if r.fixed::<19>("refusal outcome magic").map_err(decode)? != *REFUSAL_MAGIC
            || r.u16("refusal outcome major").map_err(decode)? != REFUSAL_VERSION
            || r.u16("refusal outcome minor").map_err(decode)? != 0
        {
            return Err(KernelError::Corrupt("unsupported refusal outcome".into()));
        }
        let value = Self {
            book: Id128(r.fixed("refusal outcome book").map_err(decode)?),
            principal: VId(r.u128("refusal outcome principal").map_err(decode)?),
            request_digest: r.fixed("refusal outcome request").map_err(decode)?,
            refusal_code: r
                .str(32, "refusal outcome code")
                .map_err(decode)?
                .to_string(),
            exit: r.u8("refusal outcome exit").map_err(decode)?,
            message: r
                .str(MAX_REFUSAL_TEXT_BYTES, "refusal outcome message")
                .map_err(decode)?
                .to_string(),
            cite: r
                .str(MAX_REFUSAL_TEXT_BYTES, "refusal outcome cite")
                .map_err(decode)?
                .to_string(),
            fix: r
                .str(MAX_REFUSAL_TEXT_BYTES, "refusal outcome fix")
                .map_err(decode)?
                .to_string(),
        };
        r.finish().map_err(decode)?;
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), KernelError> {
        let catalog = static_catalog()?;
        let Some(row) = catalog.by_code(&self.refusal_code) else {
            return Err(KernelError::Corrupt(format!(
                "durable refusal cites unknown code `{}`",
                self.refusal_code
            )));
        };
        if !row.durable_outcome {
            return Err(KernelError::Corrupt(format!(
                "durable refusal cites non-durable code `{}`",
                self.refusal_code
            )));
        }
        if row.exit != self.exit {
            return Err(KernelError::Corrupt(format!(
                "durable refusal `{}` has exit {}, catalog registers {}",
                self.refusal_code, self.exit, row.exit
            )));
        }
        validate_text("message", &self.message)?;
        validate_text("cite", &self.cite)?;
        validate_text("fix", &self.fix)?;
        Ok(())
    }

    /// Reconstruct the typed [`Refusal`] bound to its registered static code.
    pub fn to_refusal(&self) -> Result<Refusal, KernelError> {
        let catalog = static_catalog()?;
        let row = catalog.by_code(&self.refusal_code).ok_or_else(|| {
            KernelError::Corrupt(format!(
                "durable refusal cites unknown code `{}`",
                self.refusal_code
            ))
        })?;
        if !row.durable_outcome || row.exit != self.exit {
            return Err(KernelError::Corrupt(format!(
                "durable refusal `{}` violates catalog classification",
                self.refusal_code
            )));
        }
        Ok(Refusal::new(
            row.code.as_str(),
            row.exit,
            self.message.clone(),
            self.cite.clone(),
            self.fix.clone(),
        ))
    }
}

pub(crate) fn is_refusal_claim(row: &VertexRow) -> bool {
    matches!(
        prop(row, property::FA_PAYLOAD),
        Some(CanonicalScalar::Bytes(v)) if v.as_slice().starts_with(REFUSAL_MAGIC)
    )
}

fn refusal_claim_of(row: &VertexRow) -> Result<DurableRefusal, KernelError> {
    if row.labels.as_slice() != [label::INTENT_OUTCOME] || row.props.len() != 1 {
        return Err(KernelError::Corrupt(
            "refusal outcome root has unexpected metadata".into(),
        ));
    }
    DurableRefusal::decode(&bytes(
        row,
        property::FA_PAYLOAD,
        "refusal outcome payload",
    )?)
}

fn refusal_claim_properties(
    claim: &DurableRefusal,
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, CanonicalScalar)>, KernelError> {
    Ok(vec![(
        property::FA_PAYLOAD,
        scalar_bytes("refusal outcome", claim.canonical_bytes()?)?,
    )])
}

/// Match an existing `RefusalClaim` at `ovid` after caller authorization has
/// already succeeded. An identical request returns the recorded refusal; any
/// differing request returns `FA-REF-032` without disclosing the stored refusal.
pub(super) fn match_existing_refusal<V: Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    proposal: &EntryPayload,
    approvals: &[ApprovalRef],
) -> Outcome<()> {
    if !original(db, row)? {
        return Err(KernelError::Corrupt(format!(
            "refusal outcome {:032x} is not its immutable original record",
            row.vid.0
        )));
    }
    let claim = refusal_claim_of(row)?;
    let req_digest = request_digest(proposal, approvals)?;
    if claim.book == proposal.book_id
        && claim.principal == proposal.principal_ref
        && claim.request_digest == req_digest
    {
        Ok(Err(claim.to_refusal()?))
    } else {
        Ok(Err(key_conflict()))
    }
}

/// Read an immutable durable refusal at `vid`, verifying original birth and
/// canonical catalog invariants.
pub fn read_durable_refusal<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    vid: VId,
) -> Result<Option<(DurableRefusal, CommitSeq)>, KernelError> {
    cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
    let Some(row) = db.vertex(vid)? else {
        return Ok(None);
    };
    if !is_refusal_claim(&row) {
        return Ok(None);
    }
    if !original(db, &row)? {
        return Err(KernelError::Corrupt(format!(
            "refusal outcome {:032x} is not its immutable original record",
            row.vid.0
        )));
    }
    let claim = refusal_claim_of(&row)?;
    Ok(Some((claim, row.created_at)))
}

fn admit_refusal_publication<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(denial) = fa_policy::admit_preparation(
        capability,
        &Intent {
            principal: proposal.principal_ref,
            trunk: proposal.branch_id == Id128::TRUNK,
            op: Op::Post,
            book: book.book_id,
            legs: &[],
        },
        &Reach::whole_book(proposal.branch_id == Id128::TRUNK),
        None,
        Some(proposal.class),
    ) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    crate::policy::capability_authority_witness(txn, db, book, capability)
}

/// Execute a posting request; if the kernel refuses it with an admitted durable
/// refusal (`registries/refusal_catalog.toml` `[durable_outcome]`), record that
/// refusal immutably at `vid(IntentOutcome)` in a separate authorized
/// publication (plan §5.9). Non-durable failures return `Err(refusal)` with
/// zero writes.
pub async fn post_recording_refusal<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
) -> Outcome<PostOutcome> {
    post_recording_refusal_with_crash(db, ctx, book, req, None).await
}

/// Crash-point-injectable variant of [`post_recording_refusal`] for lab
/// recovery campaigns (`FA-ART-LAB-05`, plan §5.9 / G1-04).
#[doc(hidden)]
pub async fn post_recording_refusal_with_crash<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    crash_at: Option<fgdb::CrashPoint>,
) -> Outcome<PostOutcome> {
    ctx.commit()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    let refusal = match crate::post::post(db, ctx, book, req.clone()).await? {
        Ok(posted) => return Ok(Ok(PostOutcome::Committed(posted))),
        Err(refusal) => refusal,
    };
    let catalog = static_catalog()?;
    if !covered_class(req.proposal.class)
        || req.proposal.branch_id != Id128::TRUNK
        || !catalog.is_durable_outcome(refusal.code)
    {
        return Ok(Err(refusal));
    }
    let ovid = entry_outcome_vid(&req.proposal);
    let req_digest = request_digest(&req.proposal, &req.approvals)?;

    let mut txn = db.begin(&ctx.txn())?;
    if let Err(auth_refusal) =
        admit_refusal_publication(&txn, db, book, &req.proposal, &req.capability)?
    {
        txn.abort();
        return Ok(Err(auth_refusal));
    }
    match txn.vertex_has_label(db, ovid, label::INTENT_OUTCOME)? {
        Some(false) => {
            txn.abort();
            return Ok(Err(key_conflict()));
        }
        Some(true) => {
            let row = txn.vertex(db, ovid)?.ok_or_else(|| {
                KernelError::Corrupt("refusal outcome vanished during point read".into())
            })?;
            txn.abort();
            if !is_refusal_claim(&row) {
                return Ok(Err(key_conflict()));
            }
            if !original(db, &row)? {
                return Err(KernelError::Corrupt(format!(
                    "refusal outcome {:032x} is not its immutable original record",
                    row.vid.0
                )));
            }
            let existing = refusal_claim_of(&row)?;
            if existing.book == book.book_id
                && existing.principal == req.proposal.principal_ref
                && existing.request_digest == req_digest
            {
                return Ok(Ok(PostOutcome::Refused {
                    refusal: existing.to_refusal()?,
                    outcome: ovid,
                    recorded_at: row.created_at,
                    already_recorded: true,
                }));
            }
            return Ok(Err(key_conflict()));
        }
        None => {}
    }
    let key_vid = fa_model::entry_vid(
        book.book_id,
        &req.proposal.principal_ref.0.to_le_bytes(),
        &req.proposal.idempotency_key,
    );
    if txn.vertex_has_label(db, key_vid, label::ENTRY)?.is_some() {
        txn.abort();
        return Ok(Err(key_conflict()));
    }
    if let Err(legacy_refusal) = require_unused_legacy_key(&txn, db, book, ovid)? {
        txn.abort();
        return Ok(Err(legacy_refusal));
    }
    let claim = DurableRefusal::from_refusal(
        book.book_id,
        req.proposal.principal_ref,
        req_digest,
        &refusal,
    )?;
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        ovid,
        vec![label::INTENT_OUTCOME],
        refusal_claim_properties(&claim)?,
    );
    if let Err(error) = txn.write(db, batch) {
        txn.abort();
        return Err(error.into());
    }
    ctx.commit()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    match txn.commit_with_crash(db, &ctx.commit(), crash_at).await {
        Ok(seq) => Ok(Ok(PostOutcome::Refused {
            refusal: claim.to_refusal()?,
            outcome: ovid,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(
            fgdb::WriteError::FirstCommitterWins { .. }
            | fgdb::WriteError::AlreadyLive { .. }
            | fgdb::WriteError::IdentitySpent { .. },
        )) => {
            // A concurrent commit took the key first; never overwrite a winner.
            if let Some(row) = db.vertex(ovid)?
                && is_refusal_claim(&row)
                && original(db, &row)?
            {
                let existing = refusal_claim_of(&row)?;
                if existing.book == book.book_id
                    && existing.principal == req.proposal.principal_ref
                    && existing.request_digest == req_digest
                {
                    return Ok(Ok(PostOutcome::Refused {
                        refusal: existing.to_refusal()?,
                        outcome: ovid,
                        recorded_at: row.created_at,
                        already_recorded: true,
                    }));
                }
            }
            Ok(Err(key_conflict()))
        }
        Err(error) => Err(error.into()),
    }
}

/// Verify every durable refusal `IntentOutcome` vertex visible at `known_at`.
/// Called from [`crate::projections::verify_projections`] so `fa verify book`
/// and `fa verify projections` detect tampered, rewritten, foreign-book, or
/// non-durable refusal records.
pub(crate) fn verify_refusal_outcomes_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: CommitSeq,
) -> Result<Vec<String>, KernelError> {
    let mut drift = Vec::new();
    for row in crate::op_witness::vertices_at(db, known_at)? {
        if !is_refusal_claim(&row) {
            continue;
        }
        let desc = format!("refusal outcome {:032x}", row.vid.0);
        if row.labels.as_slice() != [label::INTENT_OUTCOME] || row.props.len() != 1 {
            drift.push(format!("{desc}: unexpected labels or property count"));
            continue;
        }
        if !original(db, &row)? {
            drift.push(format!("{desc}: not its immutable original birth"));
            continue;
        }
        match refusal_claim_of(&row) {
            Ok(claim) => {
                if claim.book != book.book_id {
                    drift.push(format!("{desc}: belongs to another book"));
                }
            }
            Err(error) => drift.push(format!("{desc}: invalid payload: {error}")),
        }
    }
    Ok(drift)
}
