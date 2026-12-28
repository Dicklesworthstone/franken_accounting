//! Portable PostEntry rehearsal and verified publication (fa-we7).
//!
//! The same production transaction stages every accounting effect for both
//! operations. Planning hashes that exact native delta, retains the sealed
//! input and resolved Entry, and aborts. Commit authenticates the artifact,
//! checks current external authority, and reproduces the same delta at the
//! same basis. It then appends only immutable certificate retention to that
//! very transaction. It never refreshes witnesses after their comparison.
//!
//! The pinned substrate has no public native application-object store.
//! Consequently this contract retains a Certificate graph vertex and a
//! strong CITES edge in the posting commit; its public digest is not an OID
//! and Entry.plan_certificate stays None. This also keeps the accounting
//! effect transcript acyclic, including scheduled reversal target digests.

use asupersync::fs::Vfs;
use fa_intents::{PlanCertificate, PostIntent, PostPlan, ReplacementPlan};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Disposition, EntryClass, EntryPayload, Erasable, Id128, Pending, domain_digest,
    entry_vid,
};
use fa_policy::Capability;
use fgdb::{Database, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

use crate::genesis::BookContext;
use crate::object::{self, ObjectKind};
use crate::policy;
use crate::post::{
    Admission, PostPreparation, PostRequest, Posted, prepare_plan, prepare_replacement_pair,
    prepare_replacement_pair_admitted, prepare_verified_plan,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{edge_id, replacement_vid, resolution_vid, reversal_vid, scalar_bytes};

/// Only this verifier can discharge a required rehearsal for a single or
/// replacement plan, after authenticating the artifact and caller binding.
/// Publication still reproduces and compares all original native effects.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifiedPostPlan {
    stage_allocation_driver: bool,
}

impl VerifiedPostPlan {
    pub(crate) fn stages_allocation_driver(self) -> bool {
        self.stage_allocation_driver
    }
}

fn invalidated(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        message,
        "plan §10.4; fa-we7; Appendix H R-POST-PLAN (exact basis, authenticated proposal and native effects)",
        "run a fresh PostEntry dry-run with the current capability and required approvals, then commit its unchanged plan before another publication",
    )
}

fn codec(error: fa_intents::IntentError) -> KernelError {
    KernelError::Corrupt(format!("kernel-produced post plan: {error}"))
}

fn authentication(
    book: &BookContext,
    certificate: &PlanCertificate,
) -> Result<[u8; 32], KernelError> {
    let key = fgdb_crypto::derive_key("fa:post-plan-authentication-key:v1", &book.seal_key.0);
    let bytes = certificate.authentication_bytes().map_err(codec)?;
    Ok(fgdb_crypto::keyed_hash(&key, &bytes).0)
}

fn same_tag(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn request(intent: &PostIntent, capability: Capability) -> PostRequest {
    PostRequest {
        proposal: intent.proposal().clone(),
        approvals: intent.approvals().to_vec(),
        capability,
        plan_certificate: None,
    }
}

/// Run every production posting law and stage every native effect, then
/// release the transaction without a publication. Already recorded intents
/// are refused: a fresh plan must describe an actual prospective effect.
/// A token with a coordinate scope caveat (plan §14.2) is refused before
/// anything is read, because [`commit_plan`] admits only whole-book
/// coordinates. A class caveat is checked against the actual proposal: no plan is
/// issued that its own token could never commit, with one deliberate
/// exception. An Agent-profile token may rehearse a trunk post (plan §15.3:
/// `fa post --dry-run` is implied for Agents), so the full law can be checked
/// before a Human acts. That plan binds the Agent's capability, and
/// [`commit_plan`] refuses it (FA-REF-013), so it is a rehearsal only: no
/// Agent plan can publish to trunk.
/// A resident owner may carry verified committed-prefix history; `None`
/// performs the same checks from the literal history. Aborting a rehearsal
/// never adds its proposed effects to either committed-prefix cache.
pub fn plan_post<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    intent: PostIntent,
    carried: Option<&mut crate::post::CarriedHistory>,
) -> Outcome<PostPlan> {
    plan_in(db, ctx, book, capability, intent, carried, None)
}

/// [`plan_post`] in `asserted` when the ManualAssertion the plan rests on is
/// staged there.
fn plan_in<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    intent: PostIntent,
    carried: Option<&mut crate::post::CarriedHistory>,
    asserted: Option<WriteTxn>,
) -> Outcome<PostPlan> {
    if let Err(d) = fa_policy::reach_class(
        &capability,
        &fa_policy::Reach::whole_book(true),
        None,
        intent.proposal().class,
    ) {
        return Ok(Err(policy::refusal(&d)));
    }
    let commitment = capability
        .commitment()
        .map_err(|e| KernelError::Corrupt(format!("capability commitment: {e}")))?;
    let expires_at = capability.expires_at();
    match prepare_plan(
        db,
        ctx,
        book,
        request(&intent, capability),
        carried,
        intent.stages_allocation_driver(),
        asserted,
    )? {
        Err(refusal) => Ok(Err(refusal)),
        Ok(PostPreparation::AlreadyRecorded(posted)) => {
            let vid = posted.entry_ref().vid.0;
            Ok(Err(Refusal::new(
                code::PLAN_INVALIDATED,
                exit::CONFLICT,
                format!(
                    "this intent is already recorded as {vid:032x} at sequence {}; no new effects were planned",
                    posted.recorded_at().0,
                ),
                "plan §10.4; fa-we7 (a plan shows effects that are still to come)",
                format!(
                    "read what it recorded with `fa entry show {vid:032x}`; a different transaction needs an idempotency_key of its own"
                ),
            )))
        }
        Ok(PostPreparation::Ready(prepared)) => {
            let entry = prepared.entry().clone();
            let mut certificate = PlanCertificate {
                book_id: entry.proposal.book_id,
                branch_id: entry.proposal.branch_id,
                principal: entry.proposal.principal_ref,
                capability_commitment: commitment,
                intent_digest: intent.digest().map_err(codec)?,
                proposal_digest: entry.proposal_digest,
                effects_digest: prepared.effects_digest()?,
                snapshot_seq: prepared.basis(),
                security_policy_epoch: prepared.security_policy_epoch(),
                expires_at,
                period: prepared.period().to_string(),
                authentication: [0; 32],
            };
            certificate.authentication = authentication(book, &certificate)?;
            let plan = PostPlan::new(intent, entry, certificate).map_err(codec)?;
            // Enforce the portable bound before returning and before claiming
            // this plan can be persisted by a caller in another process.
            plan.canonical_bytes().map_err(codec)?;
            prepared.abort();
            Ok(Ok(plan))
        }
    }
}

/// Async planning admission for checkpoint-opened reconciliation and quota history. Loading
/// retained history does not publish anything; it follows current native
/// authority and scope admission, before the ordinary synchronous pipeline.
/// `carried`, when present, belongs to this database's long-lived owner.
pub async fn plan_post_with_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    intent: PostIntent,
    carried: Option<&mut crate::post::CarriedHistory>,
) -> Outcome<PostPlan> {
    if let Err(refusal) = load_history(db, ctx, book, &capability, &intent).await? {
        return Ok(Err(refusal));
    }
    plan_post(db, ctx, book, capability, intent, carried)
}

/// The history a plan of `intent` may need, loaded once its authority is admitted.
async fn load_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    intent: &PostIntent,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::reach_class(
        capability,
        &fa_policy::Reach::whole_book(true),
        None,
        intent.proposal().class,
    ) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = crate::post::authorize_request(
        db,
        book,
        &request(intent, capability.clone()),
        crate::post::Admission::Plan,
    )? {
        return Ok(Err(refusal));
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

/// Everything that would refuse the preparer's ManualAssertion over `intent`'s
/// proposal, or the plan that rests on it, before the assertion is recorded
/// (plan §9.2, §15.3). A journaled assertion stays, so one whose entry then
/// meets a closed period, an unknown account or a limit supports nothing. The
/// plan is made in the transaction that stages the assertion, hence the laws
/// after the evidence minimum are judged too, and the transaction is released.
/// An assertion the book already holds is not judged: nothing is written.
#[allow(clippy::too_many_arguments)]
pub async fn rehearse_manual_assertion<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    signer: Option<&dyn fa_policy::PrincipalSigner>,
    intent: PostIntent,
    reason_code: u16,
    statement: Erasable<String>,
    carried: Option<&mut crate::post::CarriedHistory>,
) -> Outcome<()> {
    // A lot disposal posts only at the sequence it was computed at, and the
    // assertion is itself a commit. Its reversal keeps the disposal's basis
    // but not that law; its class admits no assertion at all.
    if intent.proposal().class == EntryClass::ORIGINAL
        && crate::disposal::has_basis(intent.proposal())
    {
        return Ok(Err(Refusal::new(
            code::ATTESTATION_SUBJECT,
            exit::REFUSAL,
            "a lot disposal posts only at the sequence it was computed at, and recording a ManualAssertion moves the book past it; nothing was recorded",
            "plan §5.10 (aggregate dependencies require the exact observed committed prefix)",
            "record the document with `fa document add <file> --json`, then prepare the disposal again with --evidence <oid>",
        )));
    }
    if let Err(refusal) = load_history(db, ctx, book, &capability, &intent).await? {
        return Ok(Err(refusal));
    }
    let asserted = match crate::attestation::stage_manual_assertion(
        db,
        ctx,
        book,
        &capability,
        signer,
        intent.proposal(),
        reason_code,
        statement,
    )? {
        Ok(Some(txn)) => txn,
        Ok(None) => return Ok(Ok(())),
        Err(refusal) => return Ok(Err(refusal)),
    };
    let planned = plan_in(db, ctx, book, capability, intent, carried, Some(asserted))?;
    Ok(planned.map(|_| ()))
}

/// The locator namespace is deliberately separate from report certificates.
/// The complete certificate digest is checked at every use; a truncated
/// vertex identity is never accepted as evidence on its own.
#[must_use]
pub fn plan_certificate_vid(book_id: Id128, digest: &[u8; 32]) -> VId {
    let hash = domain_digest(b"fa:vid:post-plan-certificate:v1", &[&book_id.0, digest]);
    let mut low = [0_u8; 16];
    low.copy_from_slice(&hash[..16]);
    VId(u128::from_le_bytes(low))
}

/// Only an authenticated kernel-issued plan reaches this helper. It repeats
/// the three identity laws used by the admitted non-migration posting
/// classes, using the retained actual proposal rather than caller text.
fn planned_entry_vid(plan: &PostPlan) -> Result<VId, Refusal> {
    let proposal = plan.proposal();
    if proposal.class == EntryClass::REVERSAL {
        return proposal
            .supersession
            .first()
            .map(|target| reversal_vid(target.target.vid))
            .ok_or_else(|| invalidated("the planned reversal has no identity target"));
    }
    if proposal.class == EntryClass::RESOLUTION {
        return proposal
            .pending
            .as_ref()
            .and_then(|pending| pending.resolution_of)
            .map(|target| resolution_vid(target.vid))
            .ok_or_else(|| invalidated("the planned resolution has no identity target"));
    }
    Ok(entry_vid(
        proposal.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    ))
}

fn retention_props(
    book: &BookContext,
    plan: &PostPlan,
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, fgdb_types::CanonicalScalar)>, KernelError> {
    Ok(vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "post plan payload",
                object::payload(
                    ObjectKind::PostPlan,
                    &plan.canonical_bytes().map_err(codec)?,
                )?,
            )?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes(
                "post plan certificate digest",
                plan.certificate().digest().map_err(codec)?.to_vec(),
            )?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("post plan book_id", book.book_id.0.to_vec())?,
        ),
    ])
}

/// Root mirrors and complete bytes are both checked. Historical inline plan
/// records retain their durable representation when retried.
fn retained_bytes_match<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    row: &fgdb::VertexRow,
    kind: ObjectKind,
    digest: [u8; 32],
    expected: &[u8],
) -> Result<bool, KernelError> {
    use crate::rows::prop;
    use fgdb_types::CanonicalScalar;
    if row.props.len() != 3
        || !matches!(prop(row, property::BOOK_ID), Some(CanonicalScalar::Bytes(v)) if v.as_slice() == book.book_id.0)
        || !matches!(prop(row, property::FA_DIGEST), Some(CanonicalScalar::Bytes(v)) if v.as_slice() == digest)
    {
        return Ok(false);
    }
    Ok(object::read(
        db,
        &ctx.query(),
        book.book_id,
        row,
        label::CERTIFICATE,
        kind,
        db.frontier()?,
        fa_intents::MAX_PLAN_BYTES,
    )? == expected)
}

/// Labels whose commits are pure derived/certified metadata and never change
/// any accounting, period, policy, capability, approval, evidence, or chart
/// witness a `PostPlan` binds (fa-1nx). An AccessEvent is a read's receipt
/// (fa-7dw): another session reading the book between a plan and its commit
/// changes nothing the plan reviewed.
const METADATA_LABELS: [fgdb_delta_types::LabelId; 7] = [
    label::REGISTER,
    label::ACCUMULATOR_STATE,
    label::TRANSPARENCY_CHECKPOINT,
    label::REGISTER_STATE,
    label::REGISTER_CHECKPOINT,
    label::CERTIFICATE,
    label::ACCESS_EVENT,
];

/// Whether admitting a plan's proposal reads the book's clock (fa-ubrl).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClockBasis {
    /// The proposal does not make posting read the clock. A clock
    /// observation between the plan and its commit is then tolerated. One
    /// other reader remains: a capability's daily spending limit judges the
    /// day by the latest tick and its usage receipt cites that tick, so the
    /// receipt is part of the staged effects and the commit's comparison of
    /// them refuses such a plan after a newer observation.
    Unread,
    /// A timed hold's deadline counts from the latest tick before its
    /// committed position, and a Posts resolution is admissible only while
    /// its hold is not due (post.rs step 7e). Neither shows in the entry's
    /// bytes or staged effects, so only an unmoved clock keeps true the
    /// deadline and the admission the plan showed.
    Read,
}

/// Conservative: a Posts resolution counts as reading the clock even when
/// its hold has no timeout, which would need the hold read to rule out.
fn clock_basis(proposal: &EntryPayload) -> ClockBasis {
    match &proposal.pending {
        Some(Pending {
            timeout_ns: Some(_),
            ..
        })
        | Some(Pending {
            disposition: Some(Disposition::Posts { .. }),
            ..
        }) => ClockBasis::Read,
        _ => ClockBasis::Unread,
    }
}

fn pair_clock_basis(plan: &ReplacementPlan) -> ClockBasis {
    if clock_basis(plan.reversal().intent().proposal()) == ClockBasis::Read
        || clock_basis(plan.replacement().intent().proposal()) == ClockBasis::Read
    {
        ClockBasis::Read
    } else {
        ClockBasis::Unread
    }
}

/// The clock observations one batch publishes (fa-ubrl). Each is a
/// `TimeControl` entry carrying a `TimeTick` payload, created with its outcome
/// claim and the book root's `LATEST_TICK` mirror (`sweep::record_tick`).
/// fad's timed loop journals one every `tick_ns`, one second by default, so a
/// plan that any observation invalidated could not be committed through a
/// timed daemon at all. An observation changes no amount, period, policy,
/// capability, approval, evidence or chart witness. Capability expiry counts
/// in commit sequences, which every commit advances alike.
///
/// Only what this batch creates counts: an entry and its claim born here, and
/// a root mirror whose new value names one of these entries at its own
/// instant. An entry that does not decode is not an observation, so its batch
/// keeps the plan invalid rather than raising an error.
#[derive(Default)]
struct ClockObservations {
    /// Each observation's entry and the instant its `TimeTick` records.
    entries: std::collections::BTreeMap<VId, u64>,
    claims: std::collections::BTreeSet<VId>,
}

impl ClockObservations {
    fn in_batch<V: Vfs + Clone>(
        db: &Database<V>,
        batch: &fgdb_delta_types::LogicalDeltaBatch,
        planned_cvid: VId,
    ) -> Result<Self, KernelError> {
        use fgdb_delta_types::DeltaRow;
        let seq = batch.commit_seq();
        let mut found = Self::default();
        let mut created_claims = std::collections::BTreeSet::new();
        for entry in batch.coordinate_entries() {
            for row in &entry.rows {
                let DeltaRow::CreateVertex {
                    vid,
                    labels,
                    valid_time,
                    ..
                } = row
                else {
                    continue;
                };
                if valid_time.is_some() || *vid == planned_cvid {
                    continue;
                }
                if labels.as_slice() == [label::INTENT_OUTCOME] {
                    created_claims.insert(*vid);
                    continue;
                }
                if labels.as_slice() != [label::ENTRY] {
                    continue;
                }
                let Some(stored) = db.vertex_at(*vid, seq)? else {
                    continue;
                };
                if !crate::entry_storage::has_class_mirror(&stored, EntryClass::TIME_CONTROL) {
                    continue;
                }
                let Ok(tick) = crate::sweep::decode_entry(&stored).map(|entry| entry.proposal)
                else {
                    continue;
                };
                let observed = match &tick.control {
                    Some(ControlPayload::TimeTick {
                        observed_utc_ns, ..
                    }) => *observed_utc_ns,
                    _ => continue,
                };
                if tick.class == EntryClass::TIME_CONTROL && tick.legs.is_empty() {
                    found.entries.insert(*vid, observed);
                    found
                        .claims
                        .insert(crate::outcome::entry_outcome_vid(&tick));
                }
            }
        }
        found.claims.retain(|claim| created_claims.contains(claim));
        Ok(found)
    }

    /// The row belongs to one of these observations: its entry or claim, or
    /// the root mirror moved to one of them.
    fn covers(&self, row: &fgdb_delta_types::DeltaRow) -> bool {
        use fgdb_delta_types::{DeltaRow, ElementId};
        match row {
            DeltaRow::CreateVertex {
                vid,
                labels,
                valid_time,
                ..
            } => {
                valid_time.is_none()
                    && ((self.entries.contains_key(vid) && labels.as_slice() == [label::ENTRY])
                        || (self.claims.contains(vid)
                            && labels.as_slice() == [label::INTENT_OUTCOME]))
            }
            DeltaRow::Property {
                elem: ElementId::Vertex(vid),
                property,
                after,
                ..
            } => {
                if *vid == crate::rows::book_root() {
                    *property == property::LATEST_TICK
                        && matches!(
                            crate::sweep::Tick::from_scalar(after.as_ref()),
                            Ok(Some(tick)) if self.entries.get(&tick.entry) == Some(&tick.observed_utc_ns)
                        )
                } else {
                    self.entries.contains_key(vid) || self.claims.contains(vid)
                }
            }
            DeltaRow::LabelMembership { vid, label: l, .. } => {
                (self.entries.contains_key(vid) && *l == label::ENTRY)
                    || (self.claims.contains(vid) && *l == label::INTENT_OUTCOME)
            }
            _ => false,
        }
    }
}

fn is_metadata_vertex_at<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    seq: fgdb_types::CommitSeq,
    planned_cvid: VId,
) -> Result<bool, KernelError> {
    if vid == planned_cvid {
        return Ok(false);
    }
    let Some(row) = db.vertex_at(vid, seq)? else {
        return Ok(false);
    };
    Ok(!row.labels.is_empty() && row.labels.iter().all(|l| METADATA_LABELS.contains(l)))
}

fn is_metadata_only_batch<V: Vfs + Clone>(
    db: &Database<V>,
    batch: &fgdb_delta_types::LogicalDeltaBatch,
    planned_cvid: VId,
    clock: ClockBasis,
) -> Result<bool, KernelError> {
    use fgdb_delta_types::{DeltaRow, ElementId};
    let seq = batch.commit_seq();
    let before_seq = fgdb_types::CommitSeq(seq.0.saturating_sub(1));
    let observations = match clock {
        ClockBasis::Unread => ClockObservations::in_batch(db, batch, planned_cvid)?,
        ClockBasis::Read => ClockObservations::default(),
    };
    for entry in batch.coordinate_entries() {
        for row in &entry.rows {
            if observations.covers(row) {
                continue;
            }
            let is_meta = match row {
                DeltaRow::CreateVertex {
                    vid,
                    labels,
                    valid_time,
                    ..
                } => {
                    valid_time.is_none()
                        && *vid != planned_cvid
                        && !labels.is_empty()
                        && labels.iter().all(|l| METADATA_LABELS.contains(l))
                }
                DeltaRow::CreateEdge {
                    src,
                    dst,
                    canonical_key,
                    valid_time,
                    ..
                } => {
                    valid_time.is_none()
                        && canonical_key.is_none()
                        && is_metadata_vertex_at(db, *src, seq, planned_cvid)?
                        && is_metadata_vertex_at(db, *dst, seq, planned_cvid)?
                }
                DeltaRow::Property { elem, property, .. } => match elem {
                    ElementId::Vertex(vid) => {
                        (*property == property::ACCUMULATOR_HEAD
                            && *vid == crate::rows::book_root())
                            || is_metadata_vertex_at(db, *vid, seq, planned_cvid)?
                    }
                    ElementId::Edge(_) => false,
                },
                DeltaRow::LabelMembership { vid, label, .. } => {
                    METADATA_LABELS.contains(label)
                        && is_metadata_vertex_at(db, *vid, seq, planned_cvid)?
                }
                DeltaRow::DeleteVertex { vid, .. } => {
                    is_metadata_vertex_at(db, *vid, before_seq, planned_cvid)?
                }
                DeltaRow::DeleteEdge { eid, .. } => {
                    if let Some(edge) = db.edge_at(*eid, before_seq)? {
                        is_metadata_vertex_at(db, edge.entry.src, before_seq, planned_cvid)?
                            && is_metadata_vertex_at(db, edge.entry.dst, before_seq, planned_cvid)?
                    } else {
                        false
                    }
                }
                DeltaRow::ValidTime { .. }
                | DeltaRow::Counter { .. }
                | DeltaRow::Escrow { .. }
                | DeltaRow::Sketch { .. }
                | DeltaRow::Schema { .. }
                | DeltaRow::Constraint { .. } => false,
            };
            if !is_meta {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// True iff `to >= from` and every commit in `(from, to]` is pure non-accounting
/// metadata (retained report certificates, register checkpoints, notary
/// accumulator checkpoints) that does not touch `planned_cvid` (fa-1nx), or,
/// for a plan whose admission reads no clock, a clock observation (fa-ubrl).
async fn accounting_unchanged_between<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    from: fgdb_types::CommitSeq,
    to: fgdb_types::CommitSeq,
    planned_cvid: VId,
    clock: ClockBasis,
) -> Result<bool, KernelError> {
    if to < from {
        return Ok(false);
    }
    if to == from {
        return Ok(true);
    }
    if db.ensure_delta_window(&ctx.commit(), from).await.is_err() {
        return Ok(false);
    }
    for batch in db.delta_since(from)? {
        let seq = batch.commit_seq();
        if seq > to {
            break;
        }
        if !is_metadata_only_batch(db, batch, planned_cvid, clock)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Exact same-plan outcome recognition precedes the accounting-frontier check.
/// This is narrower than ordinary semantic post retry: it requires the
/// unchanged Entry, certificate, and retaining edge from the same original
/// commit, with only non-accounting metadata commits allowed between the
/// plan's snapshot_seq and the entry's creation. A direct post or another
/// certificate cannot claim this outcome.
async fn recorded_plan<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &PostPlan,
    cvid: VId,
) -> Outcome<Option<Posted>> {
    let evid = match planned_entry_vid(plan) {
        Ok(vid) => vid,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(entry) = db.vertex(evid)? else {
        return Ok(Ok(None));
    };
    let Some(min_sequence) = plan.certificate().snapshot_seq.0.checked_add(1) else {
        return Ok(Err(invalidated("the plan basis has no successor sequence")));
    };
    let Some(before_entry) = entry.created_at.0.checked_sub(1) else {
        return Ok(Err(invalidated(
            "the planned identity cannot have creating sequence zero",
        )));
    };
    // Exact retry recognizes the original publication coordinate, not the
    // current head. An aggregate outcome must have followed its own basis
    // directly; later publications do not invalidate an already recorded
    // lawful outcome, and older metadata-rebased outcomes gain no authority.
    if crate::post::requires_aggregate_basis(plan.intent().proposal())?
        && let Err(refusal) = crate::post::check_aggregate_basis(
            plan.certificate().snapshot_seq,
            fgdb_types::CommitSeq(before_entry),
        )
    {
        return Ok(Err(refusal));
    }
    if entry.labels.as_slice() != [label::ENTRY]
        || entry.retired_at.is_some()
        || !crate::entry_storage::mirrors_match(&entry, plan.prepared_entry())?
        || crate::entry_storage::decode_at(db, &entry, db.frontier()?)? != *plan.prepared_entry()
        || entry.created_at.0 < min_sequence
        || db
            .vertex_at(evid, fgdb_types::CommitSeq(before_entry))?
            .is_some()
        || db.vertex_at(evid, entry.created_at)?.as_ref() != Some(&entry)
        || !crate::outcome::verify_recorded(db, &ctx.query(), book, &entry, plan.prepared_entry())?
        || !accounting_unchanged_between(
            db,
            ctx,
            plan.certificate().snapshot_seq,
            fgdb_types::CommitSeq(before_entry),
            cvid,
            clock_basis(plan.intent().proposal()),
        )
        .await?
    {
        return Ok(Err(invalidated(
            "the planned identity is occupied by a different or changed Entry",
        )));
    }
    let Some(certificate) = db.vertex(cvid)? else {
        return Ok(Err(invalidated(
            "the recorded Entry has no retained evidence for this exact plan",
        )));
    };
    if certificate.labels.as_slice() != [label::CERTIFICATE]
        || certificate.retired_at.is_some()
        || !retained_bytes_match(
            db,
            ctx,
            book,
            &certificate,
            ObjectKind::PostPlan,
            plan.certificate().digest().map_err(codec)?,
            &plan.canonical_bytes().map_err(codec)?,
        )?
        || certificate.created_at != entry.created_at
        || db
            .vertex_at(cvid, fgdb_types::CommitSeq(before_entry))?
            .is_some()
        || db.vertex_at(cvid, certificate.created_at)?.as_ref() != Some(&certificate)
    {
        return Ok(Err(invalidated(
            "the retained plan certificate changed or was not recorded with the Entry",
        )));
    }
    let eid = edge_id(relation::CITES, evid, cvid);
    let Some(edge) = db.edge(eid)? else {
        return Ok(Err(invalidated(
            "the recorded Entry has no strong CITES edge to this plan certificate",
        )));
    };
    if edge.entry.src != evid
        || edge.entry.dst != cvid
        || edge.entry.relation != relation::CITES
        || edge.entry.created_at != entry.created_at
        || edge.entry.retired_at.is_some()
        || !edge.props.is_empty()
        || db.edge_at(eid, entry.created_at)?.as_ref() != Some(&edge)
    {
        return Ok(Err(invalidated(
            "the plan's retaining edge changed or was not recorded with the Entry",
        )));
    }
    Ok(Ok(Some(Posted::AlreadyRecorded {
        entry_ref: plan.prepared_entry().entry_ref(evid),
        recorded_at: entry.created_at,
    })))
}

/// Commit an authenticated portable plan under a *current*, externally
/// supplied capability. No field in the artifact grants authority. A stale
/// accounting frontier, changed policy, changed preparation, or forged plan
/// returns PlanInvalidated (exit 6), with no publication.
/// The optional committed-prefix history accelerates the same native checks;
/// it grants no authority and cannot replace authentication or effect equality.
pub async fn commit_plan<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    plan: PostPlan,
    carried: Option<&mut crate::post::CarriedHistory>,
) -> Outcome<Posted> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(error) = plan.validate() {
        return Ok(Err(invalidated(error.to_string())));
    }
    let proposal = plan.intent().proposal();
    // This API opens only this book's trunk. Reject a forged foreign branch
    // before admission can mistake it for an Agent's writable draft, and
    // before even the frontier or revocation identity is observed.
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Ok(Err(invalidated(
            "the plan does not target this book's writable trunk coordinate",
        )));
    }
    let explicit: Vec<_> = proposal
        .legs
        .iter()
        .map(|leg| (leg.amount.unit, leg.amount.mantissa))
        .collect();
    // Authentication of the plan never replaces admission of the caller.
    // Do this before observing the identity, retained certificate, or head.
    if let Err(denial) = fa_policy::admit_base_for_post(
        &capability,
        &fa_policy::Intent {
            principal: proposal.principal_ref,
            trunk: proposal.branch_id == Id128::TRUNK,
            op: fa_policy::Op::Post,
            book: book.book_id,
            legs: &explicit,
        },
    )
    .and_then(|()| {
        fa_policy::reach_class(
            &capability,
            &fa_policy::Reach::whole_book(true),
            None,
            proposal.class,
        )
    }) {
        return Ok(Err(policy::refusal_in(book, &denial)));
    }
    if let Err(denial) = fa_policy::current(&capability, db.frontier()?) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = policy::capability_admitted(db, book, &capability)? {
        return Ok(Err(refusal));
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let certificate = plan.certificate();
    let commitment = capability
        .commitment()
        .map_err(|e| KernelError::Corrupt(format!("capability commitment: {e}")))?;
    if certificate.book_id != book.book_id
        || certificate.branch_id != Id128::TRUNK
        || certificate.principal != capability.holder()
        || certificate.capability_commitment != commitment
        || certificate.expires_at != capability.expires_at()
    {
        return Ok(Err(invalidated(
            "the plan belongs to a different coordinate or acting capability",
        )));
    }
    if !same_tag(
        &authentication(book, certificate)?,
        &certificate.authentication,
    ) {
        return Ok(Err(invalidated(
            "the plan was not issued by this book or its authenticated fields changed",
        )));
    }
    let digest = certificate.digest().map_err(codec)?;
    let cvid = plan_certificate_vid(book.book_id, &digest);
    match recorded_plan(db, ctx, book, &plan, cvid).await? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(Some(posted)) => return Ok(Ok(posted)),
        Ok(None) => {}
    }
    let head = db.frontier()?;
    // Metadata tolerance belongs to point-only plans. An aggregate artifact
    // retains its reviewed committing prefix even when a later publication
    // changes no point witness or accounting amount (plan §5.10).
    if crate::post::requires_aggregate_basis(plan.intent().proposal())?
        && let Err(refusal) = crate::post::check_aggregate_basis(certificate.snapshot_seq, head)
    {
        return Ok(Err(refusal));
    }
    if !accounting_unchanged_between(
        db,
        ctx,
        certificate.snapshot_seq,
        head,
        cvid,
        clock_basis(plan.intent().proposal()),
    )
    .await?
    {
        return Ok(Err(invalidated(format!(
            "the plan's basis {} is no longer the current committed prefix",
            certificate.snapshot_seq.0,
        ))));
    }
    let mut judgment_bytes = [0_u8; 16];
    judgment_bytes.copy_from_slice(&digest[..16]);
    let judgment_id = Id128(judgment_bytes);
    let judgment = fa_policy::sod::CachedJudgment {
        judgment_id,
        book_id: book.book_id,
        payload_digest: certificate.proposal_digest,
        planned_at: certificate.snapshot_seq,
        security_policy_epoch: certificate.security_policy_epoch,
        watched_keys: std::collections::BTreeSet::from([
            certificate.proposal_digest,
            certificate.effects_digest,
        ]),
    };
    let mut judgment_cache = fa_policy::sod::JudgmentCache::new();
    judgment_cache.insert_judgment(judgment.clone());
    let permit_holder = capability.holder();
    let permit = match fa_policy::sod::SingleUsePermit::issue(
        &capability,
        Id128(cvid.0.to_le_bytes()),
        fa_policy::Op::Post,
        &judgment,
        head,
    )
    .map_err(|e| KernelError::Corrupt(format!("steward permit: {e}")))?
    {
        Ok(permit) => permit,
        Err(fa_policy::sod::PermitDenial::Policy(denial)) => {
            return Ok(Err(policy::refusal(&denial)));
        }
        Err(denial) => {
            return Ok(Err(invalidated(format!(
                "steward permit refused commit_plan: {denial:?}"
            ))));
        }
    };
    let mut fresh = None;
    let (reconciliation, capacity) = match carried {
        Some(carried) => (&mut carried.reconciliation, Some(&mut carried.capacity)),
        None => (&mut fresh, None),
    };
    let mut prepared = match prepare_verified_plan(
        db,
        ctx,
        book,
        request(plan.intent(), capability),
        VerifiedPostPlan {
            stage_allocation_driver: plan.intent().stages_allocation_driver(),
        },
        reconciliation,
    )? {
        Err(refusal) => {
            return Ok(Err(invalidated(format!(
                "production revalidation refused the plan: {} ({})",
                refusal.message, refusal.code,
            ))));
        }
        Ok(PostPreparation::AlreadyRecorded(_)) => {
            return Ok(Err(invalidated(
                "the identity was recorded without this plan's verified retaining evidence",
            )));
        }
        Ok(PostPreparation::Ready(prepared)) => prepared,
    };
    if prepared.basis() != head
        || prepared.security_policy_epoch() != certificate.security_policy_epoch
        || prepared.period() != certificate.period
        || prepared.entry() != plan.prepared_entry()
        || prepared.effects_digest()? != certificate.effects_digest
    {
        prepared.abort();
        return Ok(Err(invalidated(
            "the current production transaction does not reproduce the planned proposal, policy, period, or native effects",
        )));
    }
    let emptiness: fa_policy::sod::EmptinessWitness = match judgment_cache.verify_emptiness(
        judgment_id,
        head,
        prepared.security_policy_epoch(),
    ) {
        Ok(witness) => witness,
        Err(denial) => {
            prepared.abort();
            return Ok(Err(invalidated(format!(
                "steward emptiness witness refused commit_plan: {denial:?}"
            ))));
        }
    };
    let mut permit_gate = fa_policy::sod::PermitGate::new();
    let closure: fa_policy::sod::DecisionClosure = match permit_gate.consume(
        &permit,
        &fa_policy::sod::PermitTarget {
            book_id: book.book_id,
            actor: permit_holder,
            op: fa_policy::Op::Post,
            payload_digest: certificate.proposal_digest,
            commit_at: head,
            current_epoch: prepared.security_policy_epoch(),
        },
        &judgment_cache,
    ) {
        Ok(closure) => closure,
        Err(fa_policy::sod::PermitDenial::Policy(denial)) => {
            prepared.abort();
            return Ok(Err(policy::refusal(&denial)));
        }
        Err(denial) => {
            prepared.abort();
            return Ok(Err(invalidated(format!(
                "steward permit gate refused commit_plan: {denial:?}"
            ))));
        }
    };
    debug_assert_eq!(closure.emptiness_witness_digest, emptiness.witness_digest);
    let evid = match planned_entry_vid(&plan) {
        Ok(vid) => vid,
        Err(refusal) => {
            prepared.abort();
            return Ok(Err(refusal));
        }
    };
    if db.vertex(cvid)?.is_some() {
        prepared.abort();
        return Ok(Err(invalidated(
            "the plan certificate locator is already occupied without its atomic Entry outcome",
        )));
    }
    let mut batch = WriteBatch::new(relation::CITES);
    object::stage(
        &ctx.query(),
        &mut batch,
        book.book_id,
        cvid,
        label::CERTIFICATE,
        ObjectKind::PostPlan,
        &plan.canonical_bytes().map_err(codec)?,
    )?;
    batch.create_vertex(
        cvid,
        vec![label::CERTIFICATE],
        retention_props(book, &plan)?,
    );
    batch.add_edge(edge_id(relation::CITES, evid, cvid), evid, cvid, vec![]);
    prepared.retain_plan(db, batch)?;
    // No await or re-read/replan occurs between the effect comparison and
    // publication; &mut Database holds the single-writer handle throughout.
    match prepared.commit_in(db, ctx, None, capacity).await? {
        Err(refusal) if refusal.exit == exit::CONFLICT => Ok(Err(invalidated(refusal.message))),
        Ok(Posted::AlreadyRecorded { .. }) => {
            match recorded_plan(db, ctx, book, &plan, cvid).await? {
                Err(refusal) => Ok(Err(refusal)),
                Ok(Some(posted)) => Ok(Ok(posted)),
                Ok(None) => Ok(Err(invalidated(
                    "a publication race did not retain this exact plan outcome",
                ))),
            }
        }
        other => Ok(other),
    }
}

fn replacement_authentication(
    book: &BookContext,
    plan: &ReplacementPlan,
) -> Result<[u8; 32], KernelError> {
    let key = fgdb_crypto::derive_key(
        "fa:replacement-plan-authentication-key:v1",
        &book.seal_key.0,
    );
    Ok(fgdb_crypto::keyed_hash(&key, &plan.authentication_bytes().map_err(codec)?).0)
}

fn replacement_retention(
    book: &BookContext,
    plan: &ReplacementPlan,
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, fgdb_types::CanonicalScalar)>, KernelError> {
    Ok(vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "correction plan payload",
                object::payload(
                    ObjectKind::ReplacementPlan,
                    &plan.canonical_bytes().map_err(codec)?,
                )?,
            )?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes(
                "correction certificate digest",
                plan.certificate_digest().map_err(codec)?.to_vec(),
            )?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("correction plan book", book.book_id.0.to_vec())?,
        ),
    ])
}

fn replacement_members(plan: &ReplacementPlan) -> [(VId, &PostPlan); 2] {
    // ReplacementPlan::validate requires exactly one common target on both
    // members, and its private fields cannot bypass that constructor.
    let target = plan.reversal().proposal().supersession[0].target.vid;
    [
        (reversal_vid(target), plan.reversal()),
        (replacement_vid(target), plan.replacement()),
    ]
}

fn replacement_retention_batch(
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &ReplacementPlan,
) -> Result<WriteBatch, KernelError> {
    let cvid = plan_certificate_vid(book.book_id, &plan.certificate_digest().map_err(codec)?);
    let mut batch = WriteBatch::new(relation::CITES);
    object::stage(
        &ctx.query(),
        &mut batch,
        book.book_id,
        cvid,
        label::CERTIFICATE,
        ObjectKind::ReplacementPlan,
        &plan.canonical_bytes().map_err(codec)?,
    )?;
    batch.create_vertex(
        cvid,
        vec![label::CERTIFICATE],
        replacement_retention(book, plan)?,
    );
    for (vid, _) in replacement_members(plan) {
        batch.add_edge(edge_id(relation::CITES, vid, cvid), vid, cvid, vec![]);
    }
    Ok(batch)
}

/// Rehearse the complete correction, including settlement undo and the
/// replacement's use of the reversal overlay. Both members are sealed into
/// one authenticated artifact. An Agent may rehearse but cannot publish it.
/// A checkpoint-opened daily quota uses [`plan_replacement_with_history`]
/// to hydrate its native creation history before this synchronous pipeline.
/// `carried`, when supplied, belongs to this database's resident owner and
/// summarizes only committed history; neither rehearsed member enters it.
pub fn plan_replacement<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    reversal: PostIntent,
    replacement: PostIntent,
    carried: Option<&mut crate::CarriedHistory>,
) -> Outcome<ReplacementPlan> {
    for intent in [&reversal, &replacement] {
        if let Err(d) = fa_policy::reach_class(
            &capability,
            &fa_policy::Reach::whole_book(true),
            None,
            intent.proposal().class,
        ) {
            return Ok(Err(policy::refusal(&d)));
        }
    }
    let commitment = capability
        .commitment()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let (prior, preparation) = match prepare_replacement_pair(
        db,
        ctx,
        book,
        request(&reversal, capability.clone()),
        request(&replacement, capability.clone()),
        true,
        carried,
    )? {
        Ok(prepared) => prepared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if prior.is_some() {
        return Ok(Err(invalidated(
            "the correction's reversal is already recorded; a new atomic pair cannot include a prior publication",
        )));
    }
    let mut prepared = match preparation {
        PostPreparation::AlreadyRecorded(_) => {
            return Ok(Err(invalidated(
                "this correction is already recorded; no new pair was planned",
            )));
        }
        PostPreparation::Ready(prepared) => prepared,
    };
    let Some((first, period)) = prepared.paired_entry() else {
        return Err(KernelError::Corrupt(
            "correction rehearsal omitted its reversal".into(),
        ));
    };
    let make = |intent: PostIntent, entry: fa_model::Entry, period: &str| {
        let certificate = PlanCertificate {
            book_id: entry.proposal.book_id,
            branch_id: entry.proposal.branch_id,
            principal: entry.proposal.principal_ref,
            capability_commitment: commitment,
            intent_digest: intent.digest().map_err(codec)?,
            proposal_digest: entry.proposal_digest,
            effects_digest: prepared.effects_digest()?,
            snapshot_seq: prepared.basis(),
            security_policy_epoch: prepared.security_policy_epoch(),
            expires_at: capability.expires_at(),
            period: period.to_string(),
            authentication: [0; 32],
        };
        PostPlan::new(intent, entry, certificate).map_err(codec)
    };
    let unsigned = ReplacementPlan::new(
        make(reversal, first.clone(), period)?,
        make(replacement, prepared.entry().clone(), prepared.period())?,
    )
    .map_err(codec)?;
    let tag = replacement_authentication(book, &unsigned)?;
    let sign = |member: &PostPlan| {
        let mut certificate = member.certificate().clone();
        certificate.authentication = tag;
        PostPlan::new(
            member.intent().clone(),
            member.prepared_entry().clone(),
            certificate,
        )
        .map_err(codec)
    };
    let plan = ReplacementPlan::new(sign(unsigned.reversal())?, sign(unsigned.replacement())?)
        .map_err(codec)?;
    // Check the actual native retention budget before presenting a plan that
    // another process will commit. This stages only; abort publishes nothing.
    prepared.retain_plan(db, replacement_retention_batch(ctx, book, &plan)?)?;
    prepared.abort();
    Ok(Ok(plan))
}

/// Hydrate the complete native creation prefix required by a daily quota
/// only after both requests pass current authority and portable-plan scope
/// admission. Loading history consumes no budget and publishes no entries.
pub async fn plan_replacement_with_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    reversal: PostIntent,
    replacement: PostIntent,
    carried: Option<&mut crate::CarriedHistory>,
) -> Outcome<ReplacementPlan> {
    for intent in [&reversal, &replacement] {
        if let Err(denial) = fa_policy::reach_class(
            &capability,
            &fa_policy::Reach::whole_book(true),
            None,
            intent.proposal().class,
        ) {
            return Ok(Err(policy::refusal(&denial)));
        }
    }
    for intent in [&reversal, &replacement] {
        if let Err(refusal) = crate::post::authorize_request(
            db,
            book,
            &request(intent, capability.clone()),
            crate::post::Admission::Plan,
        )? {
            return Ok(Err(refusal));
        }
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    plan_replacement(db, ctx, book, capability, reversal, replacement, carried)
}

/// Lost acknowledgements return both original outcomes only when both
/// immutable entries, the joint certificate and both retaining edges were
/// born in the same publication. A direct correction cannot claim this plan.
async fn recorded_replacement<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &ReplacementPlan,
    cvid: VId,
) -> Outcome<Option<(Posted, Posted)>> {
    let members = replacement_members(plan);
    let rows = [db.vertex(members[0].0)?, db.vertex(members[1].0)?];
    if rows.iter().all(Option::is_none) {
        return Ok(Ok(None));
    }
    let (Some(first), Some(second)) = (&rows[0], &rows[1]) else {
        return Ok(Err(invalidated(
            "only one member of the planned correction is recorded",
        )));
    };
    let sequence = first.created_at;
    let Some(before) = sequence.0.checked_sub(1).map(fgdb_types::CommitSeq) else {
        return Ok(Err(invalidated(
            "a correction cannot have creating sequence zero",
        )));
    };
    if (crate::post::requires_aggregate_basis(plan.reversal().intent().proposal())?
        || crate::post::requires_aggregate_basis(plan.replacement().intent().proposal())?)
        && let Err(refusal) =
            crate::post::check_aggregate_basis(plan.reversal().certificate().snapshot_seq, before)
    {
        return Ok(Err(refusal));
    }
    if sequence != second.created_at
        || sequence <= plan.reversal().certificate().snapshot_seq
        || !accounting_unchanged_between(
            db,
            ctx,
            plan.reversal().certificate().snapshot_seq,
            before,
            cvid,
            pair_clock_basis(plan),
        )
        .await?
    {
        return Ok(Err(invalidated(
            "the correction was not recorded atomically against the reviewed basis",
        )));
    }
    for ((vid, member), row) in members.into_iter().zip([first, second]) {
        if row.labels.as_slice() != [label::ENTRY]
            || row.retired_at.is_some()
            || !crate::entry_storage::mirrors_match(row, member.prepared_entry())?
            || crate::entry_storage::decode_at(db, row, db.frontier()?)? != *member.prepared_entry()
            || db.vertex_at(vid, before)?.is_some()
            || db.vertex_at(vid, sequence)?.as_ref() != Some(row)
            || !crate::outcome::verify_recorded(
                db,
                &ctx.query(),
                book,
                row,
                member.prepared_entry(),
            )?
        {
            return Ok(Err(invalidated(
                "a planned correction member differs from its original immutable entry",
            )));
        }
        let eid = edge_id(relation::CITES, vid, cvid);
        let Some(edge) = db.edge(eid)? else {
            return Ok(Err(invalidated(
                "a correction member has no retaining edge to the joint certificate",
            )));
        };
        if edge.entry.src != vid
            || edge.entry.dst != cvid
            || edge.entry.relation != relation::CITES
            || edge.entry.created_at != sequence
            || edge.entry.retired_at.is_some()
            || !edge.props.is_empty()
            || db.edge_at(eid, sequence)?.as_ref() != Some(&edge)
        {
            return Ok(Err(invalidated(
                "a correction certificate retaining edge changed or was not published with both entries",
            )));
        }
    }
    let Some(certificate) = db.vertex(cvid)? else {
        return Ok(Err(invalidated(
            "the correction has no retained evidence for this exact plan",
        )));
    };
    if certificate.labels.as_slice() != [label::CERTIFICATE]
        || certificate.retired_at.is_some()
        || certificate.created_at != sequence
        || !retained_bytes_match(
            db,
            ctx,
            book,
            &certificate,
            ObjectKind::ReplacementPlan,
            plan.certificate_digest().map_err(codec)?,
            &plan.canonical_bytes().map_err(codec)?,
        )?
        || db.vertex_at(cvid, before)?.is_some()
        || db.vertex_at(cvid, sequence)?.as_ref() != Some(&certificate)
    {
        return Ok(Err(invalidated(
            "the joint correction certificate changed or was recorded separately",
        )));
    }
    let posted = |(vid, member): (VId, &PostPlan)| Posted::AlreadyRecorded {
        entry_ref: member.prepared_entry().entry_ref(vid),
        recorded_at: sequence,
    };
    Ok(Ok(Some((posted(members[0]), posted(members[1])))))
}

/// Authenticate, revalidate and atomically publish both reviewed members.
/// The artifact supplies no authority and cannot bypass either member's
/// current policy, SoD or accounting checks, including on an exact retry.
pub async fn commit_replacement_plan<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    plan: ReplacementPlan,
    mut carried: Option<&mut crate::CarriedHistory>,
) -> Outcome<(Posted, Posted)> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(error) = plan.validate() {
        return Ok(Err(invalidated(error.to_string())));
    }
    let certificate = plan.replacement().certificate();
    if certificate.book_id != book.book_id || certificate.branch_id != Id128::TRUNK {
        return Ok(Err(invalidated(
            "the correction does not target this book's trunk",
        )));
    }
    for member in [plan.reversal(), plan.replacement()] {
        let proposal = member.intent().proposal();
        let explicit: Vec<_> = proposal
            .legs
            .iter()
            .map(|leg| (leg.amount.unit, leg.amount.mantissa))
            .collect();
        if let Err(denial) = fa_policy::admit_base_for_post(
            &capability,
            &fa_policy::Intent {
                principal: proposal.principal_ref,
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.book_id,
                legs: &explicit,
            },
        )
        .and_then(|()| {
            fa_policy::reach_class(
                &capability,
                &fa_policy::Reach::whole_book(true),
                None,
                proposal.class,
            )
        }) {
            return Ok(Err(policy::refusal_in(book, &denial)));
        }
    }
    let commitment = capability
        .commitment()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if certificate.principal != capability.holder()
        || certificate.capability_commitment != commitment
        || certificate.expires_at != capability.expires_at()
        || !same_tag(
            &replacement_authentication(book, &plan)?,
            &certificate.authentication,
        )
    {
        return Ok(Err(invalidated(
            "the correction plan changed or belongs to a different acting capability",
        )));
    }
    let admission = Admission::VerifiedPlan(VerifiedPostPlan {
        stage_allocation_driver: false,
    });
    for member in [plan.reversal(), plan.replacement()] {
        if let Err(refusal) = crate::post::authorize_request(
            db,
            book,
            &request(member.intent(), capability.clone()),
            admission,
        )? {
            return Ok(Err(refusal));
        }
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let cvid = plan_certificate_vid(book.book_id, &plan.certificate_digest().map_err(codec)?);
    match recorded_replacement(db, ctx, book, &plan, cvid).await? {
        Ok(Some(posted)) => return Ok(Ok(posted)),
        Err(refusal) => return Ok(Err(refusal)),
        Ok(None) => {}
    }
    let head = db.frontier()?;
    // Metadata tolerance belongs to point-only plans. An aggregate correction
    // retains its reviewed committing prefix even when a later publication
    // changes no point witness or accounting amount (plan §5.10).
    if (crate::post::requires_aggregate_basis(plan.reversal().intent().proposal())?
        || crate::post::requires_aggregate_basis(plan.replacement().intent().proposal())?)
        && let Err(refusal) = crate::post::check_aggregate_basis(certificate.snapshot_seq, head)
    {
        return Ok(Err(refusal));
    }
    if !accounting_unchanged_between(
        db,
        ctx,
        certificate.snapshot_seq,
        head,
        cvid,
        pair_clock_basis(&plan),
    )
    .await?
    {
        return Ok(Err(invalidated(
            "the correction's accounting basis changed; rehearse the complete pair again",
        )));
    }
    let preparation = prepare_replacement_pair_admitted(
        db,
        ctx,
        book,
        request(plan.reversal().intent(), capability.clone()),
        request(plan.replacement().intent(), capability),
        admission,
        carried.as_deref_mut(),
    )?;
    let mut prepared = match preparation {
        Ok((None, PostPreparation::Ready(prepared))) => prepared,
        Err(refusal) => {
            return Ok(Err(invalidated(format!(
                "correction revalidation refused: {} ({})",
                refusal.message, refusal.code
            ))));
        }
        Ok(_) => {
            return Ok(Err(invalidated(
                "the correction identities are occupied without this plan's retained evidence",
            )));
        }
    };
    let first_matches = prepared.paired_entry().is_some_and(|(entry, period)| {
        entry == plan.reversal().prepared_entry() && period == plan.reversal().certificate().period
    });
    if !first_matches
        || prepared.entry() != plan.replacement().prepared_entry()
        || prepared.period() != certificate.period
        || prepared.basis() != head
        || prepared.security_policy_epoch() != certificate.security_policy_epoch
        || prepared.effects_digest()? != certificate.effects_digest
    {
        prepared.abort();
        return Ok(Err(invalidated(
            "the current transaction does not reproduce both reviewed entries, periods, policy and native effects",
        )));
    }
    if db.vertex(cvid)?.is_some() {
        prepared.abort();
        return Ok(Err(invalidated(
            "the correction certificate locator is occupied without both original outcomes",
        )));
    }
    prepared.retain_plan(db, replacement_retention_batch(ctx, book, &plan)?)?;
    match prepared
        .commit_in(db, ctx, None, carried.map(|history| &mut history.capacity))
        .await?
    {
        Ok(replacement @ Posted::Committed { .. }) => {
            let (vid, first) = replacement_members(&plan)[0];
            Ok(Ok((
                Posted::Committed {
                    entry_ref: first.prepared_entry().entry_ref(vid),
                    recorded_at: replacement.recorded_at(),
                    period: first.certificate().period.clone(),
                },
                replacement,
            )))
        }
        Ok(Posted::AlreadyRecorded { .. }) => {
            match recorded_replacement(db, ctx, book, &plan, cvid).await? {
                Ok(Some(posted)) => Ok(Ok(posted)),
                Err(refusal) => Ok(Err(refusal)),
                Ok(None) => Ok(Err(invalidated(
                    "a publication race did not retain both correction outcomes",
                ))),
            }
        }
        Err(refusal) if refusal.exit == exit::CONFLICT => Ok(Err(invalidated(refusal.message))),
        Err(refusal) => Ok(Err(refusal)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::entry::SCHEMA_MINOR;
    use fa_model::{
        BaseTotals, EntryOrigin, EntryPayload, Erasable, EvidenceRef, LegPayload, Oid, SealKey,
        Supersession, SupersessionKind, SymbolTable,
    };
    use fa_money::{Amount, RoundingLaw, Side, UnitRegistry};
    use fa_registry::evidence_policy::EvidencePolicy;
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::fx::{
        FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, RATE_DOCUMENT_KIND, RATE_EVIDENCE_ROLE,
    };
    use crate::genesis::{AccountSpec, UnitPolicy};

    #[test]
    fn commit_replacement_plan_refuses_metadata_rebase_for_aggregate_reversal_and_allows_point_only()
     {
        const PRINCIPAL: VId = VId(81);
        const REVIEWER: VId = VId(82);

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [0x81; 32],
            DatabaseSecurityNamespaceId([0x82; 32]),
            [0x83; 32],
        );
        let mut db = runtime
            .block_on(Database::open_memory(&ctx.commit(), keys))
            .unwrap();

        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let symbols = SymbolTable::compiled();
        let spec = crate::genesis::BookSpec {
            book_id: Id128([0x84; 16]),
            name: "Replacement plan aggregate basis test".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        runtime
            .block_on(crate::genesis::create_book(
                &mut db, &ctx, &spec, &units, &symbols,
            ))
            .unwrap();
        let book = BookContext {
            book_id: spec.book_id,
            calendar,
            units,
            seal_key: SealKey([0x85; 32]),
            symbols,
        };
        let cap = Capability::embedded(PRINCIPAL, &["post", "schema_change", "close"]).unwrap();
        let cap_rev = Capability::embedded(REVIEWER, &["approve"]).unwrap();
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let seal = |text: &str, nonce: u8| {
            Erasable::seal(
                &text.to_string(),
                None,
                &book.seal_key,
                [nonce; 32],
                [nonce; 24],
            )
        };

        let open_leaf = |db: &mut Database<_>,
                         code: &str,
                         account_type: u8,
                         unit_policy: UnitPolicy,
                         key: &[u8],
                         nonce: u8| {
            let acc_spec = AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type,
                normal_balance: 0,
                is_leaf: true,
                unit_policy,
                parent_code: None,
                limit: None,
            };
            runtime
                .block_on(crate::chart::open_account(
                    db,
                    &ctx,
                    &book,
                    &acc_spec,
                    DateDay::from_ymd(2026, 1, 1).unwrap(),
                    None,
                    PRINCIPAL,
                    day,
                    key,
                    seal(code, nonce),
                    &cap,
                ))
                .unwrap()
                .unwrap()
                .account_vid
        };
        let cash_usd = open_leaf(&mut db, "1000", 1, UnitPolicy::Single(usd), b"cash-u", 1);
        let rent_usd = open_leaf(&mut db, "6100", 5, UnitPolicy::Single(usd), b"rent-u", 2);
        let cash_eur = open_leaf(&mut db, "1010", 1, UnitPolicy::Single(eur), b"cash-e", 3);
        let rent_eur = open_leaf(&mut db, "6110", 5, UnitPolicy::Single(eur), b"rent-e", 4);
        runtime
            .block_on(crate::period_creation::create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                PRINCIPAL,
                seal("create 2026", 5),
                &cap,
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(crate::period::transition_period(
                &mut db,
                &ctx,
                &book,
                "FY2026-P03",
                fa_time::PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open-p03",
                seal("open p03", 15),
                &cap,
                &[],
            ))
            .unwrap()
            .unwrap();

        let policy = EvidencePolicy::embedded().unwrap();
        let invoice_kind = policy.kind_by_name("Invoice").unwrap().tag;
        let inv = runtime
            .block_on(crate::upload::upload_document(
                &mut db,
                &ctx,
                &book,
                &cap,
                crate::upload::UploadRequest {
                    kind: invoice_kind,
                    mime: "text/plain".into(),
                    bytes: b"invoice-evidence".to_vec(),
                    asserted_grade: None,
                },
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(crate::attestation::record_review(
                &mut db,
                &ctx,
                &book,
                &cap_rev,
                None,
                REVIEWER,
                inv.oid,
                vec![],
            ))
            .unwrap()
            .unwrap();
        let inv_ref = EvidenceRef {
            document_oid: inv.oid,
            doc_commit: inv.doc_commit,
            role: 1,
        };

        let rate_doc = FxRateDocument::new(
            FxRateTerms {
                base_unit: usd,
                quote_unit: eur,
                rate_num: 11,
                rate_den: 10,
                rounding: RoundingLaw::HalfEven,
            },
            day,
            1,
            FxRatePurpose::SpotClose,
            "ECB spot",
        )
        .unwrap();
        let rate_up = runtime
            .block_on(crate::upload::upload_document(
                &mut db,
                &ctx,
                &book,
                &cap,
                crate::upload::UploadRequest {
                    kind: RATE_DOCUMENT_KIND,
                    mime: "application/vnd.franken.fx-rate.v1".into(),
                    bytes: rate_doc.canonical_bytes().unwrap(),
                    asserted_grade: None,
                },
            ))
            .unwrap()
            .unwrap();
        let rate_ref = EvidenceRef {
            document_oid: rate_up.oid,
            doc_commit: rate_up.doc_commit,
            role: RATE_EVIDENCE_ROLE,
        };

        let make_proposal = |class: EntryClass,
                             legs: Vec<LegPayload>,
                             base_totals: Option<BaseTotals>,
                             mut evidence: Vec<EvidenceRef>,
                             supersession: Vec<Supersession>,
                             key: &[u8],
                             nonce: u8| {
            evidence.sort();
            evidence.dedup();
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            EntryPayload {
                schema_minor: SCHEMA_MINOR,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class,
                effective_date: day,
                document_date: None,
                description: seal("replacement test", nonce),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([nonce; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence,
                supersession,
                pending: None,
                external_ids: vec![],
                tags: vec![],
                extensions: vec![],
            }
        };

        // 1. Positive control: point-only USD replacement plan tolerates a
        //    pure metadata commit between planning and commit.
        let usd_orig_legs = vec![
            LegPayload::simple(Side::Debit, rent_usd, Amount::new(usd, 1_000)),
            LegPayload::simple(Side::Credit, cash_usd, Amount::new(usd, 1_000)),
        ];
        let usd_orig = runtime
            .block_on(crate::post::post(
                &mut db,
                &ctx,
                &book,
                PostRequest {
                    proposal: make_proposal(
                        EntryClass::ORIGINAL,
                        usd_orig_legs,
                        None,
                        vec![inv_ref],
                        vec![],
                        b"usd-orig",
                        10,
                    ),
                    approvals: vec![],
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
            .entry_ref();
        let usd_rev = make_proposal(
            EntryClass::REVERSAL,
            vec![
                LegPayload::simple(Side::Credit, rent_usd, Amount::new(usd, 1_000)),
                LegPayload::simple(Side::Debit, cash_usd, Amount::new(usd, 1_000)),
            ],
            None,
            vec![inv_ref],
            vec![Supersession {
                target: usd_orig,
                kind: SupersessionKind::Reverses,
                reason_code: 1,
            }],
            b"usd-rev",
            11,
        );
        let usd_rep = make_proposal(
            EntryClass::REPLACEMENT,
            vec![
                LegPayload::simple(Side::Debit, rent_usd, Amount::new(usd, 1_200)),
                LegPayload::simple(Side::Credit, cash_usd, Amount::new(usd, 1_200)),
            ],
            None,
            vec![inv_ref],
            vec![Supersession {
                target: usd_orig,
                kind: SupersessionKind::Replaces,
                reason_code: 1,
            }],
            b"usd-rep",
            12,
        );
        let usd_plan = plan_replacement(
            &mut db,
            &ctx,
            &book,
            cap.clone(),
            PostIntent::new(usd_rev, vec![]).unwrap(),
            PostIntent::new(usd_rep, vec![]).unwrap(),
            None,
        )
        .unwrap()
        .unwrap();

        let mut meta = WriteBatch::new(relation::CITES);
        meta.create_vertex(VId(99_001), vec![label::ACCESS_EVENT], vec![]);
        runtime.block_on(db.write(&ctx.commit(), meta)).unwrap();

        let committed_usd = runtime
            .block_on(commit_replacement_plan(
                &mut db,
                &ctx,
                &book,
                cap.clone(),
                usd_plan,
                None,
            ))
            .unwrap();
        assert!(
            committed_usd.is_ok(),
            "point-only replacement plan must tolerate metadata commits: {committed_usd:?}"
        );

        // 2. Negative control: foreign-currency EUR replacement plan requires
        //    an exact aggregate basis and MUST refuse after a metadata commit.
        let fx_leg = |side: Side, account: VId, eur_amt: i128, usd_amt: i128| {
            let mut leg = LegPayload::simple(side, account, Amount::new(eur, eur_amt));
            leg.base_amount = Some(Amount::new(usd, usd_amt));
            leg
        };
        let fx_totals = |usd_amt: i128| BaseTotals {
            unit_id: usd.0,
            debits: usd_amt,
            credits: usd_amt,
            fx_law_oid: FxLawId::SpotClose.oid(),
            rate_doc_oids: vec![rate_up.oid],
            residual: None,
        };
        let eur_orig = runtime
            .block_on(crate::post::post(
                &mut db,
                &ctx,
                &book,
                PostRequest {
                    proposal: make_proposal(
                        EntryClass::ORIGINAL,
                        vec![
                            fx_leg(Side::Debit, rent_eur, 1_000, 1_100),
                            fx_leg(Side::Credit, cash_eur, 1_000, 1_100),
                        ],
                        Some(fx_totals(1_100)),
                        vec![inv_ref, rate_ref],
                        vec![],
                        b"eur-orig",
                        20,
                    ),
                    approvals: vec![],
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
            .entry_ref();
        let eur_rev = make_proposal(
            EntryClass::REVERSAL,
            vec![
                fx_leg(Side::Credit, rent_eur, 1_000, 1_100),
                fx_leg(Side::Debit, cash_eur, 1_000, 1_100),
            ],
            Some(fx_totals(1_100)),
            vec![inv_ref, rate_ref],
            vec![Supersession {
                target: eur_orig,
                kind: SupersessionKind::Reverses,
                reason_code: 1,
            }],
            b"eur-rev",
            21,
        );
        let eur_rep = make_proposal(
            EntryClass::REPLACEMENT,
            vec![
                LegPayload::simple(Side::Debit, rent_usd, Amount::new(usd, 1_100)),
                LegPayload::simple(Side::Credit, cash_usd, Amount::new(usd, 1_100)),
            ],
            None,
            vec![inv_ref],
            vec![Supersession {
                target: eur_orig,
                kind: SupersessionKind::Replaces,
                reason_code: 1,
            }],
            b"eur-rep",
            22,
        );
        let eur_plan = plan_replacement(
            &mut db,
            &ctx,
            &book,
            cap.clone(),
            PostIntent::new(eur_rev.clone(), vec![]).unwrap(),
            PostIntent::new(eur_rep.clone(), vec![]).unwrap(),
            None,
        )
        .unwrap()
        .unwrap();

        let mut meta2 = WriteBatch::new(relation::CITES);
        meta2.create_vertex(VId(99_002), vec![label::ACCESS_EVENT], vec![]);
        runtime.block_on(db.write(&ctx.commit(), meta2)).unwrap();

        let err = runtime
            .block_on(commit_replacement_plan(
                &mut db,
                &ctx,
                &book,
                cap.clone(),
                eur_plan,
                None,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::PLAN_INVALIDATED);
        assert_eq!(err.exit, exit::CONFLICT);
        assert!(
            err.message.contains("aggregate basis"),
            "unexpected refusal: {}",
            err.message
        );

        // Replanning at the current head without any intervening commit succeeds.
        let fresh_eur_plan = plan_replacement(
            &mut db,
            &ctx,
            &book,
            cap.clone(),
            PostIntent::new(eur_rev, vec![]).unwrap(),
            PostIntent::new(eur_rep, vec![]).unwrap(),
            None,
        )
        .unwrap()
        .unwrap();
        assert!(
            runtime
                .block_on(commit_replacement_plan(
                    &mut db,
                    &ctx,
                    &book,
                    cap,
                    fresh_eur_plan,
                    None,
                ))
                .unwrap()
                .is_ok()
        );
    }

    /// fa-ubrl: a batch's clock observations cover only the rows they
    /// created, and the root mirror only when it names one of them at its own
    /// instant. Planted: every near miss below stays uncovered, so its batch
    /// keeps a plan invalid.
    #[test]
    fn clock_observations_cover_only_their_own_rows() {
        use fgdb_delta_types::{DeltaRow, ElementId};
        let tick = VId(0x7111);
        let claim = VId(0x7112);
        let root = ElementId::Vertex(crate::rows::book_root());
        let observations = ClockObservations {
            entries: std::collections::BTreeMap::from([(tick, 5_000)]),
            claims: std::collections::BTreeSet::from([claim]),
        };
        let mirror = |observed: u64, entry: VId| {
            let mut bytes = observed.to_le_bytes().to_vec();
            bytes.extend_from_slice(&entry.0.to_le_bytes());
            DeltaRow::Property {
                elem: root,
                property: property::LATEST_TICK,
                before: None,
                after: Some(scalar_bytes("latest_tick", bytes).unwrap()),
            }
        };
        let create = |vid: VId, labels: Vec<fgdb_delta_types::LabelId>| DeltaRow::CreateVertex {
            vid,
            birth_ordinal: 1,
            labels,
            props: Vec::new(),
            valid_time: None,
        };
        let set = |elem: ElementId, key| DeltaRow::Property {
            elem,
            property: key,
            before: None,
            after: Some(fgdb_types::CanonicalScalar::Int(1)),
        };

        assert!(observations.covers(&create(tick, vec![label::ENTRY])));
        assert!(observations.covers(&create(claim, vec![label::INTENT_OUTCOME])));
        assert!(observations.covers(&mirror(5_000, tick)));
        assert!(observations.covers(&set(ElementId::Vertex(tick), property::FA_PAYLOAD)));

        assert!(!observations.covers(&mirror(5_001, tick)));
        assert!(!observations.covers(&mirror(5_000, VId(0x7113))));
        assert!(!observations.covers(&DeltaRow::Property {
            elem: root,
            property: property::LATEST_TICK,
            before: None,
            after: None,
        }));
        assert!(!observations.covers(&set(root, property::ACCUMULATOR_HEAD)));
        assert!(!observations.covers(&create(VId(0x7114), vec![label::INTENT_OUTCOME])));
        assert!(!observations.covers(&create(tick, vec![label::ENTRY, label::CERTIFICATE])));
        assert!(!observations.covers(&set(ElementId::Vertex(VId(0x7115)), property::FA_PAYLOAD)));
        assert!(!ClockObservations::default().covers(&mirror(5_000, tick)));
    }
}
