//! Drafts (plan §15.2, Appendix A `DraftSet`, Appendix H R-BR interim
//! posture; bead fa-s7x).
//!
//! A draft is an intent log. Its history is exactly its `DraftControl`
//! records (class 25, control kind 11), each a `LifecycleTransition` on the
//! `DraftSet` vertex at [`fa_model::draft_vid`]:
//!
//! - **Open** (`0 → Open`) journals the draft's immutable body (extension 8
//!   `fa:draft-body:v1`: its book, name and owner) and creates the vertex with
//!   `state = Open`.
//! - **Plan** (`Open → Open`) journals one intent (extension 9
//!   `fa:draft-intent:v3`: the `PostIntent`'s canonical bytes, the planner's
//!   capability, and the resolved Entry with its digest). The entire ordered draft is
//!   rehearsed through the real batch pipeline first; each intent sees its
//!   predecessors' effects. Previously reviewed effects must still match.
//!   Its identity derives from the draft and the
//!   intent's key, so a retry is its recorded outcome.
//!   A v4 Plan record atomically appends a complete ordered PostBatch, retaining
//!   each member's v3 reviewed entry. The batch key uses a distinct record
//!   namespace; membership and order are part of its retry comparison.
//!   A v5 Plan record retains one complete Reversal/Replacement correction
//!   in a dedicated draft. Its members share one record and are never
//!   independently publishable or mixed with ordinary draft members.
//!   A v6 Plan record retains a complete automatic Canon selection, including
//!   its event, batch key and ordered reviewed members. Every subsequent
//!   preview, scratch rehearsal and promotion rechecks that complete group
//!   against the active catalog without flattening away its selection claim.
//!   V9 retains a sealed bank statement and its interpretation commitment.
//!   It participates in membership and review, never in the posting batch.
//!   V10 likewise retains a bank match that the owner proposes.
//! - **Promote** (`Open → Promoted`) replays the planned intents to trunk in
//!   one `PostBatch`, or through the native correction-pair protocol, in the same transaction as the
//!   record (FA-INV-09). The promoter holds `approve` (the `draft-promote`
//!   row; no Agent- or System-profile capability can) and is never the
//!   draft's owner. Each intent posts under its planner's own capability,
//!   every admission check of which runs again against current trunk —
//!   period law, ceilings, scope, revocation, evidence — except the Agent's
//!   trunk denial, which the promoter's authority answers
//!   ([`crate::post::Admission::Promote`]). The promoted entries keep the
//!   planner as their principal and point at the draft by `IN_CASE`. Their
//!   exact Entry digests must match the reviewed effects retained at Plan.
//! - **Discard** (`Open → Discarded`) closes the draft; nothing is deleted.
//!
//! Every record moves or witnesses `state` in its own transaction, so a
//! Promote and a Discard (or a Plan) racing on one draft are a
//! first-committer-wins conflict. Nothing in a draft is a trunk entry until
//! its promotion commits.

use fa_intents::{PostBatch, PostIntent};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
    Id128, Reader, TypedRef, Writer, domain_digest, draft_vid, entry_mirrors, entry_vid,
};
use fa_policy::{Capability, Denial, Intent, Op};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, QueryCx, VId};

use crate::allocation::{BalanceSource, validate_balance_source};
use crate::batch::{BatchStage, commit_batch, read_outcome, stage_draft_batch};
use crate::genesis::BookContext;
use crate::policy::{capability_witness, refusal as denial, steward};
use crate::post::Admission;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, bytes, edge_id, prop, scalar_bytes, scalar_text};

pub mod bank;
pub(crate) mod bank_match;
mod batch;
mod correction;
mod rehearsal;
mod reversal_source;
pub(crate) use batch::AutomaticDraftGroup;
use batch::decode_plan_record;
pub use batch::{plan_batch_into_draft, plan_fx_close_batch_into_draft};
pub use correction::plan_correction_into_draft;
pub(crate) use rehearsal::Rehearsing;
pub use rehearsal::{
    CloseEffectsRehearsal, DraftRehearsal, DraftRehearsalRequest, DraftRehearsalSource,
    DraftRehearsalStep, DraftSequenceRehearsal, DraftSequenceRehearsalRequest, DraftSourceRecord,
    RecurringDraftRehearsal, ReviewedRecurringTask, empty_draft_opening,
    rehearse_close_effects_into, rehearse_draft_into, rehearse_drafts_into,
    rehearse_recurring_and_drafts_into,
};
pub use reversal_source::admit_reversal_source;

/// Canonical bytes of a draft body: `u16 version ‖ book_id[16] ‖ str name ‖
/// u128 owner_principal` (extension 8).
pub const DRAFT_BODY_VERSION: u16 = 1;
/// Canonical bytes of a planned intent: `u16 version ‖ bytes post_intent ‖
/// bytes capability ‖ resolved_entry_digest[32] ‖ bytes resolved_entry`
/// (extension 9). Empty resolved bytes losslessly denote the Entry sealed
/// from the already retained exact proposal and approvals, with no plan
/// certificate. Version 1 omits both resolved fields; version 2 retains only
/// the digest. Historical versions remain readable with their original bytes.
pub const DRAFT_INTENT_VERSION: u16 = 3;
/// A draft name's bound, in bytes.
pub const MAX_DRAFT_NAME_BYTES: usize = 128;
const DRAFT_BODY_DOMAIN: &[u8] = b"fa:draft-body:v1";
const RECORD_KEY_DOMAIN: &[u8] = b"fa:draft-record-key:v1";
const PROMOTION_KEY_DOMAIN: &[u8] = b"fa:draft-promotion-key:v1";

/// The token [`Admission::Promote`] carries. Only this module makes one,
/// after admitting the promoter and before staging the promotion, so no
/// other path can waive the Agent's trunk denial.
#[derive(Clone, Copy, Debug)]
pub struct Promoting {
    closing_authorized: bool,
    branch: Id128,
}

impl Promoting {
    /// Set only after the draft factory admits the independent promoter's
    /// Close authority for this dedicated intrinsic closing draft.
    pub(crate) const fn authorizes_closing(self) -> bool {
        self.closing_authorized
    }

    pub(crate) const fn branch(self) -> Id128 {
        self.branch
    }
}

/// Only a draft's admitted preview can revalidate retained aggregate sources
/// across its own journaled planning records. This remains a zero-write plan,
/// and does not grant either promotion or direct trunk authority.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Planning(Id128);

impl Planning {
    pub(crate) const fn branch(self) -> Id128 {
        self.0
    }
}

fn planning_admission(book: &BookContext, name: &str) -> Admission {
    Admission::PlanDraft(Planning(fa_model::draft_branch(book.book_id, name)))
}

/// Authority for a source-derived draft preparation, never a general read.
/// Only [`admit_sources`] constructs this value, from a Post capability with
/// an explicit branch caveat naming its own open draft. Every use rechecks
/// the retained capability and draft; possession of a stale token grants
/// neither source access nor publication authority.
#[derive(Clone, Debug)]
pub struct DraftSourceAdmission {
    book_id: Id128,
    name: String,
    capability: Capability,
}

impl DraftSourceAdmission {
    /// The already admitted owner's draft, not a listing of book drafts.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    /// Resolve one reviewed dependency from this owner's intent log. Only
    /// complete retained Entries are usable: a historical proposal or digest
    /// alone cannot stand in for the effects the native preview admitted.
    /// This grants no publication authority; every new append and promotion
    /// still replays the complete ordered draft under its retained planners.
    pub(crate) fn retained_source_entry<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        ctx: &PurposeContexts,
        book: &BookContext,
        vid: VId,
    ) -> Outcome<Option<Entry>> {
        if let Err(refusal) = self.recheck(db, book)? {
            return Ok(Err(refusal));
        }
        let view = match owned_draft(db, ctx, book, &self.capability, &self.name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut found = None;
        for planned in &view.intents {
            let proposal = planned.intent.proposal();
            if proposal.class != EntryClass::ORIGINAL
                || fa_model::entry_vid(
                    book.book_id,
                    &proposal.principal_ref.0.to_le_bytes(),
                    &proposal.idempotency_key,
                ) != vid
            {
                continue;
            }
            if found.is_some() {
                return Err(KernelError::Corrupt(
                    "a draft repeats a retained source identity".into(),
                ));
            }
            found = planned.resolved_entry.clone();
        }
        Ok(Ok(found))
    }

    /// Re-admit before observing sources and after any suspended source I/O.
    /// Point reads suffice: preparation does not return the retained draft's
    /// members, and the eventual Plan replays its complete ordered history.
    pub fn recheck<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
    ) -> Outcome<CommitSeq> {
        if let Err(refusal) = check_name(&self.name) {
            return Ok(Err(refusal));
        }
        if self.book_id != book.book_id
            || self.capability.branch() != Some(fa_model::draft_branch(book.book_id, &self.name))
        {
            return Ok(Err(denial(&Denial::OutOfScope {
                caveat: "branch",
                value: "source-derived planning requires confinement to this named draft".into(),
            })));
        }
        if let Err(refusal) = admit(db, book, &self.capability, Kind::Plan, &self.name)? {
            return Ok(Err(refusal));
        }
        let vid = draft_vid(book.book_id, &self.name);
        let Some(row) = db.vertex(vid)? else {
            return Ok(Err(unknown_draft_refusal(
                book.book_id,
                &self.name,
                Some(&self.capability),
            )));
        };
        if !row.labels.contains(&label::DRAFT_SET) {
            return Err(KernelError::Corrupt(format!(
                "draft identity {:032x} holds a vertex that is not a DraftSet",
                vid.0
            )));
        }
        let body = draft_row_body(&row)?;
        if body.owner != self.capability.holder() {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                "only the owner may prepare source-derived intents for this draft",
                "plan §15.2 (a draft is its owner's intent log); fa-txgy.7",
                "use a capability confined to your own open draft",
            )));
        }
        let state = DraftState::from_scalar(prop(&row, property::STATE))
            .ok_or_else(|| KernelError::Corrupt(format!("draft {:032x} state mirror", vid.0)))?;
        if state != DraftState::Open {
            return Ok(Err(not_open(&body, state, Some(&self.capability))));
        }
        Ok(Ok(db.frontier()?))
    }

    /// Admit the declared template and then every derived effect before it
    /// can be disclosed. This is effect admission, so an empty subledger
    /// template can precede derivation; Plan still performs full structural,
    /// source, evidence and monetary validation of the completed intent.
    pub fn admit_proposal<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
        proposal: &EntryPayload,
    ) -> Outcome<()> {
        if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
            return Ok(Err(Refusal::new(
                code::COORDINATE,
                exit::USAGE,
                "a source-derived draft proposal must name this book and its eventual trunk destination",
                "plan §15.2 (promotion preserves the reviewed intent)",
                "build the proposal for this book and plan it into the named draft",
            )));
        }
        if let Err(refusal) = self.recheck(db, book)? {
            return Ok(Err(refusal));
        }
        crate::post::authorize_effects_in_branch(
            db,
            book,
            &self.capability,
            proposal.principal_ref,
            proposal,
            true,
            fa_model::draft_branch(book.book_id, &self.name),
        )
        .map(|result| result.map(|_| ()))
    }

    /// Admit completed source-derived effects before disclosing them. Policy
    /// diagnostics may name a rejected amount, unit or source route, so a
    /// denied output gets a bounded refusal with no derived values or detail.
    /// Caller-supplied templates retain precise diagnostics via `admit_proposal`.
    pub fn admit_derived_proposal<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
        proposal: &EntryPayload,
    ) -> Outcome<()> {
        Ok(self.admit_proposal(db, book, proposal)?.map_err(|refusal| {
            if matches!(
                refusal.code,
                code::CAPABILITY | fa_policy::denial::code::CEILING
            ) {
                Refusal::new(
                    refusal.code,
                    refusal.exit,
                    "generated posting effects exceed the capability's permitted scope or amount ceiling",
                    "plan §15.2 (source-derived effects require admission before disclosure); fa-txgy.7",
                    "use a capability that admits every generated posting effect",
                )
            } else {
                refusal
            }
        }))
    }
}

/// Admit only named-source derivation for an explicitly branch-confined
/// draft owner. The typed source factories return derived effects, never
/// documents, balances or a reusable read capability.
pub fn admit_sources<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<DraftSourceAdmission> {
    let admission = DraftSourceAdmission {
        book_id: book.book_id,
        name: name.to_string(),
        capability: capability.clone(),
    };
    Ok(admission.recheck(db, book)?.map(|_| admission))
}

/// Resolve the draft already named by a capability's branch caveat using one
/// admitted root lookup. This lets a source-only review command select the
/// owner's draft without listing other drafts or requiring balance access.
pub fn admit_sources_for_branch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<DraftSourceAdmission> {
    let Some(branch) = capability.branch().filter(|branch| *branch != Id128::TRUNK) else {
        return Ok(Err(denial(&Denial::OutOfScope {
            caveat: "branch",
            value: "source-derived review requires an explicit draft branch".into(),
        })));
    };
    if let Err(error) = fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        Op::Post,
        book.book_id,
        branch,
    ) {
        return Ok(Err(denial(&error)));
    }
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let vid = VId(u128::from_be_bytes(branch.0));
    let Some(row) = db.vertex(vid)? else {
        return Ok(Err(Refusal::new(
            code::DRAFT_UNKNOWN,
            exit::REFUSAL,
            "the capability's branch does not name an existing draft",
            "plan §15.2 (source derivation belongs to an owned open draft)",
            "open the named draft with the confined capability first",
        )));
    };
    if !row.labels.contains(&label::DRAFT_SET) {
        return Err(KernelError::Corrupt(
            "the capability's draft identity holds a different kind of vertex".into(),
        ));
    }
    let body = draft_row_body(&row)?;
    admit_sources(db, book, capability, &body.name)
}

/// The `state` projection of a `DraftSet` (lifecycle-by-transition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftState {
    Open,
    Promoted,
    Discarded,
}

impl DraftState {
    /// The `LifecycleTransition` state tag; 0 is "no draft yet".
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Promoted => 2,
            Self::Discarded => 3,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Promoted => "promoted",
            Self::Discarded => "discarded",
        }
    }

    fn scalar(self) -> CanonicalScalar {
        CanonicalScalar::Int(i64::from(self.tag()))
    }

    fn from_scalar(v: Option<&CanonicalScalar>) -> Option<Self> {
        match v {
            Some(CanonicalScalar::Int(1)) => Some(Self::Open),
            Some(CanonicalScalar::Int(2)) => Some(Self::Promoted),
            Some(CanonicalScalar::Int(3)) => Some(Self::Discarded),
            _ => None,
        }
    }
}

/// A draft's immutable body (Appendix A `DraftSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftBody {
    pub book_id: Id128,
    pub name: String,
    pub owner: VId,
}

impl DraftBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(48 + self.name.len());
        w.u16(DRAFT_BODY_VERSION)
            .fixed(&self.book_id.0)
            .str(&self.name)
            .u128(self.owner.0);
        Ok(w.finish()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        if r.u16("draft.version").map_err(decode)? != DRAFT_BODY_VERSION {
            return Err(KernelError::Corrupt(
                "unsupported draft body version".into(),
            ));
        }
        let book_id = Id128(r.fixed("draft.book_id").map_err(decode)?);
        let name = r
            .str(MAX_DRAFT_NAME_BYTES, "draft.name")
            .map_err(decode)?
            .to_string();
        let owner = VId(r.u128("draft.owner").map_err(decode)?);
        r.finish().map_err(decode)?;
        Ok(Self {
            book_id,
            name,
            owner,
        })
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            DRAFT_BODY_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }

    #[must_use]
    pub fn vid(&self) -> VId {
        draft_vid(self.book_id, &self.name)
    }
}

/// One planned intent as its Plan record journals it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedIntent {
    /// The Plan record.
    pub record: VId,
    pub recorded_at: CommitSeq,
    pub intent: PostIntent,
    /// The planner's capability, under which the promotion replays it.
    pub capability: Capability,
    /// The exact Entry rehearsed when this intent entered its ordered draft.
    /// Historical v1 draft records and scenario records have no such binding.
    pub resolved_entry_digest: Option<[u8; 32]>,
    /// Exact reviewed Entry retained by v3 for dependencies after discard or
    /// availability drift; never authority to bypass new append validation.
    pub resolved_entry: Option<Entry>,
    /// Source expectation carried by a journal-derived allocation Plan.
    pub balance_source: Option<BalanceSource>,
}

impl PlannedIntent {
    /// The entry as promotion posts it: the one retained when it was
    /// rehearsed, in which a balancing leg carries the amount that moves.
    /// Without a retained entry (older draft records, scenarios) it is the
    /// request, whose balancing leg still carries the amount asked for.
    #[must_use]
    pub fn reviewed_proposal(&self) -> &EntryPayload {
        self.resolved_entry
            .as_ref()
            .map_or(self.intent.proposal(), |entry| &entry.proposal)
    }
}

fn intent_bytes(
    intent: &PostIntent,
    capability: &Capability,
    resolved_entry_digest: Option<[u8; 32]>,
    resolved_entry: Option<&Entry>,
) -> Result<Vec<u8>, KernelError> {
    if let Some(entry) = resolved_entry {
        check_retained_entry(intent, resolved_entry_digest, entry)?;
    }
    let resolved_bytes = resolved_entry
        .map(|entry| {
            let original = intent
                .proposal()
                .clone()
                .seal(intent.approvals().to_vec(), None)?;
            if *entry == original {
                Ok(Vec::new())
            } else {
                entry.encode()
            }
        })
        .transpose()?;
    let intent = intent.canonical_bytes().map_err(intent_error)?;
    let capability = capability
        .canonical_bytes()
        .map_err(|e| KernelError::Corrupt(format!("capability bytes: {e}")))?;
    let mut w = Writer::with_capacity(8 + intent.len() + capability.len());
    w.u16(if resolved_entry.is_some() {
        DRAFT_INTENT_VERSION
    } else if resolved_entry_digest.is_some() {
        2
    } else {
        1
    })
    .bytes(&intent)
    .bytes(&capability);
    if let Some(digest) = resolved_entry_digest {
        w.fixed(&digest);
    }
    if let Some(bytes) = resolved_bytes {
        w.bytes(&bytes);
    }
    Ok(w.finish()?)
}

type DecodedIntent = (PostIntent, Capability, Option<[u8; 32]>, Option<Entry>);

fn check_retained_entry(
    intent: &PostIntent,
    digest: Option<[u8; 32]>,
    entry: &Entry,
) -> Result<(), KernelError> {
    let request =
        crate::limit::request_form(&entry.proposal)?.unwrap_or_else(|| entry.proposal.clone());
    let original =
        crate::limit::request_form(intent.proposal())?.unwrap_or_else(|| intent.proposal().clone());
    if digest != Some(entry.entry_digest)
        || entry.approvals != intent.approvals()
        || entry.plan_certificate.is_some()
        || request != original
    {
        return Err(KernelError::Corrupt(
            "draft retained Entry does not bind its original request, approvals and reviewed digest"
                .into(),
        ));
    }
    Ok(())
}

fn decode_intent(bytes: &[u8]) -> Result<DecodedIntent, KernelError> {
    let mut r = Reader::new(bytes);
    let version = r.u16("draft_intent.version").map_err(decode)?;
    if !(1..=DRAFT_INTENT_VERSION).contains(&version) {
        return Err(KernelError::Corrupt(
            "unsupported draft intent version".into(),
        ));
    }
    let intent = PostIntent::decode(
        r.bytes(fa_model::limits::MAX_ENTRY_BYTES, "draft_intent.intent")
            .map_err(decode)?,
    )
    .map_err(intent_error)?;
    if intent.stages_allocation_driver() {
        return Err(KernelError::Corrupt(
            "a draft intent cannot stage an allocation driver intake".into(),
        ));
    }
    let capability = Capability::decode(
        r.bytes(64 * 1024, "draft_intent.capability")
            .map_err(decode)?,
    )
    .map_err(|e| KernelError::Corrupt(format!("draft intent capability: {e}")))?;
    let resolved_entry_digest = if version >= 2 {
        Some(
            r.fixed("draft_intent.resolved_entry_digest")
                .map_err(decode)?,
        )
    } else {
        None
    };
    let resolved_entry = if version == DRAFT_INTENT_VERSION {
        let bytes = r
            .bytes(
                fa_model::limits::MAX_ENTRY_BYTES,
                "draft_intent.resolved_entry",
            )
            .map_err(decode)?;
        let original = intent
            .proposal()
            .clone()
            .seal(intent.approvals().to_vec(), None)?;
        let entry = if bytes.is_empty() {
            original
        } else {
            let entry = Entry::decode(bytes)?;
            if entry == original {
                return Err(KernelError::Corrupt(
                    "draft retained Entry repeats the original instead of its canonical empty encoding"
                        .into(),
                ));
            }
            entry
        };
        check_retained_entry(&intent, resolved_entry_digest, &entry)?;
        Some(entry)
    } else {
        None
    };
    r.finish().map_err(decode)?;
    Ok((intent, capability, resolved_entry_digest, resolved_entry))
}

fn decode(e: fa_model::DecodeError) -> KernelError {
    KernelError::Model(e.into())
}

fn intent_error(e: fa_intents::IntentError) -> KernelError {
    KernelError::Corrupt(format!("draft intent: {e}"))
}

/// A draft as its records state it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftView {
    pub vid: VId,
    pub body: DraftBody,
    pub state: DraftState,
    pub opened_at: CommitSeq,
    /// In planning order: the promotion's member order.
    pub intents: Vec<PlannedIntent>,
    /// Authenticated, non-posting source records. No statement contents.
    pub bank_sources: Vec<DraftSourceRecord>,
    /// Bank matches its owner proposes, which post nothing either.
    pub bank_proposals: Vec<DraftSourceRecord>,
    /// The Promote or Discard record, and the principal who made it.
    pub closed: Option<DraftClosure>,
}

impl DraftView {
    /// Its records that post nothing.
    fn bank_records(&self) -> impl Iterator<Item = &DraftSourceRecord> {
        self.bank_sources.iter().chain(&self.bank_proposals)
    }

    /// How much of the bound on one review it takes.
    fn held(&self) -> usize {
        self.intents.len() + self.bank_records().count()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftClosure {
    pub record: VId,
    pub recorded_at: CommitSeq,
    pub by: VId,
    /// A promotion's IntentOutcome and its entries, in member order.
    pub promoted: Option<(VId, Vec<EntryRef>)>,
}

/// A draft control request: the acting capability, the record's (undated,
/// book-scoped) effective date and its sealed description.
#[derive(Clone, Debug)]
pub struct DraftRequest {
    pub capability: Capability,
    pub effective_date: DateDay,
    pub description: Erasable<String>,
}

/// One recorded draft control (Open, Plan or Discard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftRecorded {
    pub draft: VId,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    /// The same record was already journaled (FA-INV-09): nothing written.
    pub already_recorded: bool,
}

/// One member's original request and exact resolved effects in an ordered
/// draft rehearsal. It carries no authority to publish a trunk entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPreviewMember {
    pub intent: PostIntent,
    pub capability_commitment: [u8; 32],
    pub entry: Entry,
    pub period: String,
}

/// A zero-write rehearsal of the complete draft in planning order, optionally
/// including a candidate being appended. This is not a portable single-entry PostPlan:
/// later members may depend on earlier members' staged effects. Promotion
/// revalidates the retained per-member Entry digests in one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPreview {
    draft: VId,
    principal: VId,
    snapshot_seq: CommitSeq,
    members: Vec<DraftPreviewMember>,
    effects_digest: [u8; 32],
}

impl DraftPreview {
    #[must_use]
    pub fn draft(&self) -> VId {
        self.draft
    }

    #[must_use]
    pub fn principal(&self) -> VId {
        self.principal
    }

    #[must_use]
    pub fn snapshot_seq(&self) -> CommitSeq {
        self.snapshot_seq
    }

    #[must_use]
    pub fn members(&self) -> &[DraftPreviewMember] {
        &self.members
    }

    #[must_use]
    pub fn effects_digest(&self) -> [u8; 32] {
        self.effects_digest
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        let mut w = Writer::new();
        w.u128(self.draft.0)
            .u128(self.principal.0)
            .u64(self.snapshot_seq.0)
            .fixed(&self.effects_digest);
        let bindings = self
            .members
            .iter()
            .map(|member| {
                Ok((
                    member.intent.digest().map_err(intent_error)?,
                    member.capability_commitment,
                    member.entry.entry_digest,
                    member.period.as_str(),
                ))
            })
            .collect::<Result<Vec<_>, KernelError>>()?;
        w.list(&bindings, |w, (request, capability, entry, period)| {
            w.fixed(request).fixed(capability).fixed(entry).str(period);
        });
        Ok(domain_digest(b"fa:draft-preview:v1", &[&w.finish()?]))
    }
}

/// A recorded Plan: the record, and the rehearsal it passed (absent on a
/// recorded retry, which rehearses nothing).
#[derive(Clone, Debug)]
pub struct DraftPlanned {
    pub recorded: DraftRecorded,
    pub plan: Option<DraftPreview>,
}

/// A recorded promotion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPromoted {
    pub draft: VId,
    pub control_entry: VId,
    pub outcome: VId,
    /// The promoted entries, in member order.
    pub entries: Vec<EntryRef>,
    /// Each entry's resolved period; empty for a recorded promotion.
    pub periods: Vec<String>,
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

#[derive(Clone, Copy)]
enum Kind {
    Open,
    Plan,
    PlanBatch,
    PlanCorrection,
    PlanBank,
    PlanBankMatch,
    Promote,
    Discard,
}

impl Kind {
    fn transition(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Plan
            | Self::PlanBatch
            | Self::PlanCorrection
            | Self::PlanBank
            | Self::PlanBankMatch => "Plan",
            Self::Promote => "Promote",
            Self::Discard => "Discard",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Plan => 1,
            Self::Promote => 2,
            Self::Discard => 3,
            Self::PlanBatch => 4,
            Self::PlanCorrection => 5,
            Self::PlanBank => 6,
            Self::PlanBankMatch => 7,
        }
    }

    fn states(self) -> (u8, DraftState) {
        match self {
            Self::Open => (0, DraftState::Open),
            Self::Plan
            | Self::PlanBatch
            | Self::PlanCorrection
            | Self::PlanBank
            | Self::PlanBankMatch => (DraftState::Open.tag(), DraftState::Open),
            Self::Promote => (DraftState::Open.tag(), DraftState::Promoted),
            Self::Discard => (DraftState::Open.tag(), DraftState::Discarded),
        }
    }
}

/// A record's idempotency key: `H(domain ‖ kind ‖ draft ‖ discriminator)`,
/// within the key bound whatever the intent's own key.
fn record_key(kind: Kind, draft: VId, discriminator: &[u8]) -> Vec<u8> {
    domain_digest(
        RECORD_KEY_DOMAIN,
        &[&[kind.tag()], &draft.0.to_le_bytes(), discriminator],
    )
    .to_vec()
}

fn record_vid(book: &BookContext, proposal: &EntryPayload) -> VId {
    entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    )
}

/// The registered draft records reserve the same successful-intent key as
/// postings and batches. Only their canonical lifecycle shapes qualify for
/// the immutable, claim-free historical retry exception.
pub(crate) fn is_lifecycle_control(entry: &Entry, vid: VId) -> bool {
    let p = &entry.proposal;
    if p.class != EntryClass::DRAFT_CONTROL
        || p.branch_id != Id128::TRUNK
        || p.document_date.is_some()
        || p.effective_period.is_some()
        || !p.legs.is_empty()
        || !p.unit_totals.is_empty()
        || p.base_totals.is_some()
        || p.session_ref.is_some()
        || !p.evidence.is_empty()
        || !p.supersession.is_empty()
        || p.pending.is_some()
        || !p.external_ids.is_empty()
        || !p.tags.is_empty()
        || !entry.approvals.is_empty()
        || entry.plan_certificate.is_some()
        || vid
            != entry_vid(
                p.book_id,
                &p.principal_ref.0.to_le_bytes(),
                &p.idempotency_key,
            )
    {
        return false;
    }
    let EntryOrigin::Control {
        control_kind: ControlKind::DRAFT_TRANSITION,
        spec_body_digest,
    } = &p.origin
    else {
        return false;
    };
    let Some(ControlPayload::LifecycleTransition {
        object_ref,
        from,
        to,
        proof_refs,
        reason_code: 0,
    }) = &p.control
    else {
        return false;
    };
    let (kind, discriminator) = match (*from, *to, p.extensions.as_slice(), proof_refs.as_slice()) {
        (0, 1, [(fa_model::entry::DRAFT_BODY_EXTENSION, bytes)], []) => {
            let Ok(body) = DraftBody::decode(bytes) else {
                return false;
            };
            if body.book_id != p.book_id
                || body.owner != p.principal_ref
                || body.vid() != *object_ref
                || body.digest().ok().as_ref() != Some(spec_body_digest)
                || body.canonical_bytes().ok().as_ref() != Some(bytes)
            {
                return false;
            }
            (Kind::Open, Vec::new())
        }
        (1, 1, [(fa_model::entry::DRAFT_INTENT_EXTENSION, bytes)], []) => {
            let Ok(record) = decode_plan_record(bytes) else {
                return false;
            };
            if record.members.iter().any(|(intent, capability, ..)| {
                capability.holder() != p.principal_ref
                    || intent.proposal().principal_ref != p.principal_ref
                    || intent.proposal().book_id != p.book_id
                    || intent.proposal().branch_id != Id128::TRUNK
            }) {
                return false;
            }
            (record.kind, record.discriminator)
        }
        (1, 2, [], [TypedRef::Vertex(_)]) => (Kind::Promote, Vec::new()),
        (1, 3, [], []) => (Kind::Discard, Vec::new()),
        _ => return false,
    };
    p.idempotency_key == record_key(kind, *object_ref, &discriminator)
}

async fn witness_record<V: asupersync::fs::Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    evid: VId,
) -> Outcome<Option<VertexRow>> {
    crate::outcome::witness_control_record(
        txn,
        db,
        ctx,
        book,
        proposal.principal_ref,
        &proposal.idempotency_key,
        evid,
        EntryClass::DRAFT_CONTROL,
    )
    .await
}

/// A fresh append/promotion must not share a key with any prior successful
/// intent, even when that intent has a target-derived Entry identity.
async fn witness_fresh_record<V: asupersync::fs::Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    evid: VId,
) -> Outcome<()> {
    Ok(
        match witness_record(txn, db, ctx, book, proposal, evid).await? {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(crate::outcome::key_conflict()),
            Err(refusal) => Err(refusal),
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn record_proposal(
    book: &BookContext,
    body: &DraftBody,
    kind: Kind,
    principal: VId,
    discriminator: &[u8],
    req: &DraftRequest,
    proof_refs: Vec<TypedRef>,
    extensions: Vec<(u16, Vec<u8>)>,
) -> Result<EntryPayload, KernelError> {
    let draft = body.vid();
    let (from, to) = kind.states();
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::DRAFT_CONTROL,
        effective_date: req.effective_date,
        document_date: None,
        description: req.description.clone(),
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::LifecycleTransition {
            object_ref: draft,
            from,
            to: to.tag(),
            proof_refs,
            reason_code: 0,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: record_key(kind, draft, discriminator),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::DRAFT_TRANSITION,
            spec_body_digest: body.digest()?,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    })
}

/// Pre-observation base admission for `promote_draft` (`FA-INV-10`,
/// `fa-0hs4.24`): requires a `Human` principal holding `approve`, `trunk`
/// branch reach, unpinned `known_at`, no `requires_dry_run` caveat, and
/// current unrevoked authority on `book`. Proposal-union reach across every
/// member of the `DraftSet` on `Id128::TRUNK` is enforced in [`promote_draft`]
/// before staging or observing member sources.
pub fn admit_promote<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<()> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    admit(db, book, capability, Kind::Promote, name)
}

/// Authority before any read (doctrine 8): the `DraftControl` row's preparer
/// op for `kind`, held by the acting principal, current at the head. A
/// draft record is not a trunk entry, so an Agent may open, plan into and
/// discard its draft (plan §14.4).
fn admit<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    kind: Kind,
    name: &str,
) -> Outcome<()> {
    let op = steward()?
        .transition_op("DraftControl", kind.transition())
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "sod_policy.toml registers no DraftControl {} rule; the record is refused, never unconstrained",
                kind.transition()
            ))
        })?;
    if matches!(kind, Kind::Promote) {
        if let Err(d) = fa_policy::admit_base(
            capability,
            &Intent {
                principal: capability.holder(),
                trunk: true,
                op,
                book: book.book_id,
                legs: &[],
            },
        ) {
            return Ok(Err(denial(&d)));
        }
        if let Some(held) = capability.branch()
            && held != Id128::TRUNK
        {
            return Ok(Err(denial(&Denial::OutOfScope {
                caveat: "branch",
                value: format!("branch {}", Id128::TRUNK.to_hex()),
            })));
        }
        if let Some(pin) = capability.known_at_pin() {
            return Ok(Err(denial(&Denial::OutOfScope {
                caveat: "known_at",
                value: format!(
                    "an act at the book head (the token is pinned at known-at <= {})",
                    pin.0
                ),
            })));
        }
    } else if let Err(d) = fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        op,
        book.book_id,
        fa_model::draft_branch(book.book_id, name),
    ) {
        return Ok(Err(denial(&d)));
    }
    // Every lifecycle path, including a retained retry that returns before
    // opening a transaction, needs current issuance and revocation admission
    // before it observes the draft. Writers still witness authority in txn.
    crate::policy::current_at(db, book, capability).map(|result| result.map(|_| ()))
}

fn usage(message: impl Into<String>, fix: &str) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message.into(),
        "plan §15.2, Appendix A DraftSet (bead fa-s7x)",
        fix,
    )
}

/// Recovery for a missing draft after admission to its container. `None`
/// denotes the unbound operator route. A confined list cannot help find a
/// missing draft because it would only check the same name again.
pub fn unknown_draft_refusal(
    book_id: Id128,
    name: &str,
    capability: Option<&Capability>,
) -> Refusal {
    let admits = |op| {
        capability.is_none_or(|cap| {
            fa_policy::admit_draft_container(
                cap,
                cap.holder(),
                op,
                book_id,
                fa_model::draft_branch(book_id, name),
            )
            .is_ok()
        })
    };
    let open = if admits(Op::Post) {
        let command_name = crate::refusal::command_word(name);
        if command_name == name {
            format!("open this draft with `fa draft new {command_name}`")
        } else {
            "open this exact named draft".into()
        }
    } else {
        "ask a principal authorized for this draft to open it".into()
    };
    let fix = if capability.is_none_or(|cap| cap.branch().is_none()) && admits(Op::Read) {
        format!("list the book's drafts with `fa draft list --json`, or {open}")
    } else {
        open
    };
    Refusal::new(
        code::DRAFT_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no draft named `{name}`"),
        "plan §15.2 (drafts; bead fa-s7x)",
        fix,
    )
    .at("draft", name)
}

/// The first `<name>-<n>` (n in 2..=64) that names no draft yet, within the
/// name bound: the fresh draft a closed draft's fix plans into.
fn fresh_name<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    name: &str,
) -> Result<Option<String>, KernelError> {
    for n in 2..=64u32 {
        let candidate = format!("{name}-{n}");
        if candidate.len() > MAX_DRAFT_NAME_BYTES {
            return Ok(None);
        }
        cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
        if db.vertex(draft_vid(book.book_id, &candidate))?.is_none() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

const NEW_DRAFT_AUTHORITY: &str =
    "obtain a capability for a new draft, then open it from a session bound to that capability";

fn not_open(body: &DraftBody, state: DraftState, capability: Option<&Capability>) -> Refusal {
    let fix = match capability {
        // Commands in a refusal become tool suggestions for the current session.
        Some(capability) if capability.branch().is_some() => NEW_DRAFT_AUTHORITY,
        Some(_) => "open a new draft with `fa draft new <name>` and plan the intents into it",
        None => "select a retained prefix where the draft was open and had planned intents",
    };
    Refusal::new(
        code::DRAFT_NOT_OPEN,
        exit::REFUSAL,
        format!(
            "draft `{}` is {}: it takes no further records",
            body.name,
            state.name()
        ),
        "plan §15.2 (a promoted or discarded draft is closed; its history is immutable)",
        fix,
    )
}

fn check_name(name: &str) -> Result<(), Refusal> {
    if name.is_empty()
        || name.len() > MAX_DRAFT_NAME_BYTES
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(usage(
            "a draft name is 1..=128 bytes with no surrounding whitespace or control characters",
            "fa draft new <name>   (for example close-2026-03)",
        ));
    }
    Ok(())
}

fn conflict_with(row: &VertexRow) -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!(
            "this draft record's identity holds different content; the recorded entry is {:032x}",
            row.vid.0
        ),
        "plan §4.9 (identity is derived; content is bound by proposal_digest)",
        "resubmit the identical record to get its recorded outcome, or use a new name or intent key",
    )
}

/// The identical record's outcome, or the conflict (plan §4.9: exact bytes,
/// else a seal-aware semantic comparison under the book key).
fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    proposal: &EntryPayload,
) -> Outcome<CommitSeq> {
    // This pure helper decodes only the inline controls this writer emits.
    // A shared-key monetary entry, including a fragmented one, is a conflict.
    if !crate::entry_storage::has_class_mirror(row, EntryClass::DRAFT_CONTROL) {
        return Ok(Err(conflict_with(row)));
    }
    let (stored, recorded_at) = crate::post::entry_of(row)?;
    if !crate::outcome::verify_control_recorded(db, row, &stored)? {
        return Err(KernelError::Corrupt(
            "draft record does not retain its original atomic intent outcome".into(),
        ));
    }
    if stored.proposal_digest == proposal.proposal_digest()? {
        return Ok(Ok(recorded_at));
    }
    match (
        stored.proposal.semantic_digest(&book.seal_key),
        proposal.semantic_digest(&book.seal_key),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(Ok(recorded_at)),
        (Ok(_), Ok(_)) => Ok(Err(conflict_with(row))),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                format!(
                    "the recorded draft record {:032x} has erased text, so a retry cannot be judged identical",
                    row.vid.0
                ),
                "plan §4.9, §14.6 (erasure leaves identity, not plaintext)",
                "use a new name or intent key",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}

fn draft_row_body(row: &VertexRow) -> Result<DraftBody, KernelError> {
    let payload = bytes(row, property::FA_PAYLOAD, "draft._fa_payload")?;
    let body = DraftBody::decode(&payload)?;
    // The requested name admits a logical branch before this row is read.
    // Its retained body must denote that same identity before a private
    // planning, promotion or rehearsal token can use the body's name.
    if body.vid() != row.vid
        || payload != body.canonical_bytes()?
        || bytes(row, property::FA_DIGEST, "draft._fa_digest")? != body.digest()?
        || bytes(row, property::BOOK_ID, "draft.book_id")? != body.book_id.0
        || crate::rows::text(row, property::CODE, "draft.code")? != body.name
    {
        return Err(KernelError::Corrupt(format!(
            "draft {:032x} payload does not match its identity or mirrors",
            row.vid.0
        )));
    }
    Ok(body)
}

/// Whether a reader admitted to the draft container may inspect its contents.
fn draft_visible_to(capability: &Capability, owner: VId) -> bool {
    capability.branch().is_none() || owner == capability.holder() || capability.holds(Op::Approve)
}

/// Load the identity and owner before a caller decides whether it may replay
/// the draft's lifecycle records and member intents.
fn draft_header<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    vid: VId,
) -> Result<Option<(VertexRow, DraftBody)>, KernelError> {
    cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
    let Some(row) = db.vertex(vid)? else {
        return Ok(None);
    };
    if !row.labels.contains(&label::DRAFT_SET) {
        return Err(KernelError::Corrupt(format!(
            "draft identity {:032x} holds a vertex that is not a DraftSet",
            vid.0
        )));
    }
    let body = draft_row_body(&row)?;
    Ok(Some((row, body)))
}

/// Witness the draft inside `txn` (a property-granular point read of its
/// state): a Promote or Discard that commits first makes this transaction a
/// first-committer-wins conflict. Scratch rehearsal passes no live capability.
fn witness_open<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    capability: Option<&Capability>,
    name: &str,
) -> Outcome<DraftBody> {
    let vid = draft_vid(book.book_id, name);
    let Some(row) = txn.vertex(db, vid)? else {
        return Ok(Err(match capability {
            Some(capability) => unknown_draft_refusal(book.book_id, name, Some(capability)),
            None => rehearsal::missing_draft(name),
        }));
    };
    if !row.labels.contains(&label::DRAFT_SET) {
        return Err(KernelError::Corrupt(format!(
            "draft identity {:032x} holds a vertex that is not a DraftSet",
            vid.0
        )));
    }
    let body = draft_row_body(&row)?;
    let state = DraftState::from_scalar(txn.vertex_scalar(db, vid, property::STATE)?.as_ref())
        .ok_or_else(|| KernelError::Corrupt(format!("draft {:032x} state mirror", vid.0)))?;
    if state != DraftState::Open {
        return Ok(Err(not_open(&body, state, capability)));
    }
    Ok(Ok(body))
}

/// Open state alone does not change when another Plan is appended. Bind the
/// complete reviewed intent set to the native adjacency witness as well, so
/// concurrent planning cannot mix operations or add an unreviewed member to
/// a promotion. The Open record and every atomic Plan record are its members.
fn witness_membership<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    view: &DraftView,
) -> Outcome<()> {
    let open = entry_vid(
        book.book_id,
        &view.body.owner.0.to_le_bytes(),
        &record_key(Kind::Open, view.vid, &[]),
    );
    let expected: std::collections::BTreeSet<_> = std::iter::once(open)
        .chain(view.intents.iter().map(|member| member.record))
        .chain(view.bank_records().map(|record| record.entry_ref.vid))
        .collect();
    let actual: std::collections::BTreeSet<_> = txn
        .in_neighbours(db, view.vid, relation::IN_CASE)?
        .into_iter()
        .collect();
    if actual != expected {
        return Ok(Err(fcw(
            "the draft's planned membership changed",
            "draft operation",
        )));
    }
    Ok(Ok(()))
}

fn fcw(detail: &str, what: &str) -> Refusal {
    Refusal::new(
        code::CONFLICT,
        exit::CONFLICT,
        format!("a concurrent commit invalidated a witness this {what} read: {detail}"),
        "FG-LAW-FCW-01 (first committer wins)",
        "retry; if the draft was promoted or discarded meanwhile, the retry says so",
    )
}

/// Commit a draft record's transaction, mapping the substrate's outcomes.
async fn finish<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    mut txn: WriteTxn,
    proposal: &EntryPayload,
    draft: VId,
    control_entry: VId,
) -> Outcome<DraftRecorded> {
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(DraftRecorded {
            draft,
            control_entry,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(fcw(&detail, "draft record")))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(control_entry)? {
            Some(row) => Ok(
                recorded_or_conflict(db, book, &row, proposal)?.map(|recorded_at| DraftRecorded {
                    draft,
                    control_entry,
                    recorded_at,
                    already_recorded: true,
                }),
            ),
            None => Ok(Err(fcw(
                "the draft record key was claimed concurrently",
                "draft record",
            ))),
        },
        Err(e) => Err(e.into()),
    }
}

/// Open the draft `name` owned by the capability's holder: one commit
/// journaling the Open record, the `DraftSet` vertex with its immutable body
/// and `state = Open`, and the record's `IN_CASE` edge to it.
pub async fn open_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
) -> Outcome<DraftRecorded> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Open, name)? {
        return Ok(Err(r));
    }
    let body = DraftBody {
        book_id: book.book_id,
        name: name.to_string(),
        owner: req.capability.holder(),
    };
    let body_bytes = body.canonical_bytes()?;
    let proposal = record_proposal(
        book,
        &body,
        Kind::Open,
        body.owner,
        &[],
        &req,
        Vec::new(),
        vec![(fa_model::entry::DRAFT_BODY_EXTENSION, body_bytes.clone())],
    )?;
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the Open record is not a valid DraftControl entry",
            "open the draft with `fa draft new <name>`",
        )));
    }
    let draft = body.vid();
    let evid = record_vid(book, &proposal);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // The capability is not revoked (plan §14.2): the first read.
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let previous = match witness_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        Ok(previous) => previous,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = previous {
        txn.abort();
        return Ok(
            recorded_or_conflict(db, book, &row, &proposal)?.map(|recorded_at| DraftRecorded {
                draft,
                control_entry: evid,
                recorded_at,
                already_recorded: true,
            }),
        );
    }
    if let Some(existing) = txn.vertex(db, draft)? {
        txn.abort();
        let fix = if req.capability.branch().is_some() {
            NEW_DRAFT_AUTHORITY
        } else if req.capability.holds(Op::Read)
            && draft_row_body(&existing)
                .is_ok_and(|body| draft_visible_to(&req.capability, body.owner))
        {
            "choose another name, or inspect it with `fa draft show <name> --json`"
        } else {
            "choose another name and open it with `fa draft new <name>`"
        };
        return Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!("draft `{name}` already exists"),
            "plan §15.2 (one draft per name in a book)",
            fix,
        )));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("draft._fa_payload", body_bytes)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("draft._fa_digest", body.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("draft.code", name)?),
        (property::STATE, DraftState::Open.scalar()),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.create_vertex(draft, vec![label::DRAFT_SET], props);
    in_case.add_edge(edge_id(relation::IN_CASE, evid, draft), evid, draft, vec![]);
    txn.write(db, in_case)?;
    finish(db, ctx, book, txn, &proposal, draft, evid).await
}

fn changed_effects(name: &str, index: usize, reason: &str) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        format!("draft `{name}` member {index}: {reason}; nothing was recorded"),
        "plan §15.2 (promotion preserves the ordered draft's reviewed effects)",
        "review current availability and open a new draft with the intended effects",
    )
    .at("member", index)
}

fn check_resolved_members(
    name: &str,
    planned: &[PlannedIntent],
    resolved: &[EntryRef],
) -> Result<(), Refusal> {
    if planned.len() != resolved.len() {
        return Err(changed_effects(name, 0, "the reviewed membership changed"));
    }
    for (index, (planned, resolved)) in planned.iter().zip(resolved).enumerate() {
        match planned.resolved_entry_digest {
            Some(digest) if digest != resolved.entry_digest => {
                return Err(changed_effects(
                    name,
                    index,
                    "the resolved entry differs from its reviewed effects",
                ));
            }
            None if planned
                .intent
                .proposal()
                .extensions
                .iter()
                .any(|(tag, _)| *tag == fa_model::entry::BALANCING_EXTENSION) =>
            {
                return Err(changed_effects(
                    name,
                    index,
                    "a historical balancing request has no retained reviewed effects",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn revalidate_balance_sources<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    query: &QueryCx,
    book: &BookContext,
    at: CommitSeq,
    view: &DraftView,
) -> Outcome<bool> {
    let mut has_source = false;
    for (index, planned) in view.intents.iter().enumerate() {
        if let Some(source) = &planned.balance_source {
            if let Err(refusal) = validate_balance_source(
                db,
                query,
                book,
                &planned.capability,
                at,
                planned.intent.proposal(),
                source,
            )? {
                return Ok(Err(refusal.at("member", index)));
            }
            has_source = true;
        }
    }
    Ok(Ok(has_source))
}

enum IncomingSource<'a> {
    Balance(&'a BalanceSource),
    FxClose(&'a crate::revaluation::FxCloseDraftSource),
}

fn admit_draft_member<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    admission: Admission,
    capability: &Capability,
    proposal: &EntryPayload,
    approvals: &[fa_model::ApprovalRef],
) -> Outcome<()> {
    let request = crate::post::PostRequest {
        proposal: proposal.clone(),
        approvals: approvals.to_vec(),
        capability: capability.clone(),
        plan_certificate: None,
    };
    let scope = match crate::post::authorize_request(db, book, &request, admission)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if proposal.class == EntryClass::ALLOCATION {
        let basis = match crate::allocation::admit(proposal) {
            Ok(Some(basis)) => basis,
            Ok(None) => return Err(KernelError::Corrupt("allocation has no basis".into())),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = crate::allocation::admit_target_scope(
            book,
            &basis,
            proposal,
            capability,
            scope.as_ref(),
            admission.effect_branch(proposal.branch_id),
        ) {
            return Ok(Err(refusal));
        }
    }
    if crate::disposal::has_basis(proposal)
        && !admission.admits_confined_draft_sources(capability)
        && let Err(refusal) = crate::disposal::authorize(db, book, capability)?
    {
        return Ok(Err(refusal));
    }
    if proposal.class == EntryClass::CLOSING
        && let Err(refusal) = crate::closing::authorize_draft_preparation(db, book, capability)?
    {
        return Ok(Err(refusal));
    }
    if crate::asset_cost::has_basis(proposal)
        && let Err(refusal) = crate::asset_cost::authorize(db, book, capability)?
    {
        return Ok(Err(refusal));
    }
    if (proposal.class == EntryClass::REVALUATION || crate::revaluation::is_source_bound(proposal))
        && let Err(refusal) = crate::revaluation::authorize(db, book, capability)?
    {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

async fn preview_ordered<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    view: &DraftView,
    candidates: &[(PostIntent, &Capability)],
    incoming_group: Option<AutomaticDraftGroup>,
    incoming_source: Option<IncomingSource<'_>>,
) -> Outcome<DraftPreview> {
    if correction::is_correction(view) {
        if !candidates.is_empty() {
            return Ok(Err(correction::dedicated()));
        }
        return correction::preview(db, ctx, book, view).await;
    }
    let mut members: Vec<_> = view.intents.iter().map(|i| i.intent.clone()).collect();
    let mut capabilities: Vec<_> = view.intents.iter().map(|i| i.capability.clone()).collect();
    for (intent, capability) in candidates {
        members.push(intent.clone());
        capabilities.push((*capability).clone());
    }
    let batch = match PostBatch::for_draft(promotion_key(view.vid), members) {
        Ok(batch) => batch,
        Err(error) => {
            return Ok(Err(usage(
                format!(
                    "draft `{}` does not form one batch: {error}",
                    view.body.name
                ),
                "plan compatible intents into one draft in execution order",
            )));
        }
    };
    // Every retained planner is admitted before loading native history; a
    // caller's authority cannot replace a previous member's capability.
    for (intent, capability) in batch.members().iter().zip(&capabilities) {
        if let Err(refusal) = admit_draft_member(
            db,
            book,
            planning_admission(book, &view.body.name),
            capability,
            intent.proposal(),
            intent.approvals(),
        )? {
            return Ok(Err(refusal));
        }
    }
    if let Err(refusal) = verify_plan_history(db, ctx, book, view).await? {
        return Ok(Err(refusal));
    }
    let mut groups = batch::retained_groups(db, book, view)?;
    groups.automatic.extend(incoming_group);
    let staged = match stage_draft_batch(
        db,
        ctx,
        book,
        &capabilities,
        &batch,
        planning_admission(book, &view.body.name),
        &groups.automatic,
    )? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(BatchStage::Recorded(_)) => {
            return Err(KernelError::Corrupt(format!(
                "draft `{}` is open but its promotion batch is already recorded",
                view.body.name
            )));
        }
        Ok(BatchStage::Staged(staged)) => staged,
    };
    let query = ctx.query();
    let at = staged.txn.basis();
    if let Err(refusal) =
        groups.revalidate_sources(db, ctx, book, at, view, staged.prepared_entries())?
    {
        staged.txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(source) = incoming_source {
        let checked = match source {
            IncomingSource::Balance(source) => {
                let [(intent, capability)] = candidates else {
                    return Err(KernelError::Corrupt(
                        "a balance source requires one draft candidate".into(),
                    ));
                };
                validate_balance_source(
                    db,
                    &query,
                    book,
                    capability,
                    at,
                    intent.proposal(),
                    source,
                )?
            }
            IncomingSource::FxClose(source) => {
                let Some((_, capability)) = candidates.first() else {
                    return Err(KernelError::Corrupt(
                        "an FX close source requires an incoming batch".into(),
                    ));
                };
                source.revalidate(
                    db,
                    ctx,
                    book,
                    capability,
                    at,
                    staged.prepared_entries()[..view.intents.len()].iter(),
                )?
            }
        };
        if let Err(refusal) = checked {
            staged.txn.abort();
            return Ok(Err(refusal));
        }
    }
    if let Err(refusal) = check_resolved_members(
        &view.body.name,
        &view.intents,
        &staged.entries[..view.intents.len()],
    ) {
        staged.txn.abort();
        return Ok(Err(refusal));
    }
    let mut members = Vec::with_capacity(batch.members().len());
    for (((intent, capability), entry), period) in batch
        .members()
        .iter()
        .zip(&capabilities)
        .zip(staged.prepared_entries())
        .zip(&staged.periods)
    {
        members.push(DraftPreviewMember {
            intent: intent.clone(),
            capability_commitment: capability
                .commitment()
                .map_err(|e| KernelError::Corrupt(format!("draft capability: {e}")))?,
            entry: entry.clone(),
            period: period.clone(),
        });
    }
    let preview = DraftPreview {
        draft: view.vid,
        principal: view.body.owner,
        snapshot_seq: staged.txn.basis(),
        members,
        effects_digest: staged.txn.staged_effect_digest()?.0,
    };
    staged.txn.abort();
    Ok(Ok(preview))
}

/// Current planning authority and ownership precede member-history access.
fn owned_draft<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<DraftView> {
    if let Err(refusal) = check_name(name) {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit(db, book, capability, Kind::Plan, name)? {
        return Ok(Err(refusal));
    }
    let view = match transition_view(db, ctx, book, name, capability, Kind::Plan)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(admit_retained_members(db, book, capability, &view)?.map(|()| view))
}

fn admit_retained_members<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    view: &DraftView,
) -> Outcome<()> {
    // Ownership outlives a grant. A new token must cover the retained
    // requests and their resolved effects before returning entries to a
    // dependency builder or even the digest of the whole draft.
    for planned in &view.intents {
        if &planned.capability == capability {
            continue;
        }
        let requested = planned.intent.proposal();
        let resolved = planned.resolved_entry.as_ref().map(|entry| &entry.proposal);
        for proposal in std::iter::once(requested).chain(resolved.filter(|p| *p != requested)) {
            if let Err(refusal) = admit_draft_member(
                db,
                book,
                planning_admission(book, &view.body.name),
                capability,
                proposal,
                planned.intent.approvals(),
            )? {
                let refused = Refusal::new(
                    refusal.code,
                    refusal.exit,
                    "the current capability does not admit the complete draft",
                    "plan §15.2 (draft preparation under current authority)",
                    "use a capability covering every planned request and its reviewed effects",
                );
                // The owner may hear which right is missing. Any other ground
                // would say what a member holds.
                let right = refusal.rerun_args();
                return Ok(Err(if right.is_empty() {
                    refused
                } else {
                    refused.rerun_with(right.to_vec())
                }));
            }
        }
    }
    Ok(Ok(()))
}

/// Check the caller's role on the immutable draft header before decoding
/// state or traversing member records. The caller admits its operation first.
fn transition_view<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    capability: &Capability,
    kind: Kind,
) -> Outcome<DraftView> {
    let query = ctx.query();
    let Some((row, body)) = draft_header(db, &query, draft_vid(book.book_id, name))? else {
        return Ok(Err(unknown_draft_refusal(
            book.book_id,
            name,
            Some(capability),
        )));
    };
    let owner = body.owner == capability.holder();
    match kind {
        Kind::Promote if owner => {
            return Ok(Err(denial(&Denial::SelfApproval {
                rule: "draft-promote".into(),
                approver: capability.holder(),
            })));
        }
        Kind::Discard if !owner && !capability.holds(Op::Approve) => {
            return Ok(Err(denial(&Denial::MissingOp {
                op: Op::Approve,
                what: format!("discarding draft `{name}`, which another principal owns"),
            })));
        }
        Kind::Plan
        | Kind::PlanBatch
        | Kind::PlanCorrection
        | Kind::PlanBank
        | Kind::PlanBankMatch
        | Kind::Open
            if !owner =>
        {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                format!("only the owner may prepare further intents for draft `{name}`"),
                "plan §15.2 (a draft is its owner's intent log)",
                "open your own draft with `fa draft new <name>`",
            )));
        }
        _ => {}
    }
    Ok(Ok(view_of(db, &query, &row, body)?))
}

/// Review digests of one non-empty draft (`fa-r8zg.43` item 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DraftReviewDigest {
    /// Effective non-housekeeping book sequence bound by `source_digest`.
    pub effective_known_at: CommitSeq,
    /// Whole-book review digest (changes on any non-housekeeping commit or draft change).
    pub source_digest: [u8; 32],
    /// Draft-entries-only digest for narrow-scope reviewers (`None` for drafts
    /// holding a `Closing` entry or any bank statement).
    pub entries_only_digest: Option<[u8; 32]>,
}

/// Compute the current review digests for `name` using the closed
/// non-housekeeping effective-position rule (`fa-r8zg.43` item 4).
pub async fn draft_review_digest<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
) -> Outcome<Option<DraftReviewDigest>> {
    let Some(view) = read_draft(db, &ctx.query(), book, name)? else {
        return Ok(Err(unknown_draft_refusal(book.book_id, name, None)));
    };
    let Some(source) = (match verify_plan_history(db, ctx, book, &view).await? {
        Ok(opt) => opt,
        Err(refusal) => return Ok(Err(refusal)),
    }) else {
        return Ok(Ok(None));
    };
    let min_seq = source
        .plans
        .last()
        .map_or(source.open.recorded_at, |p| p.recorded_at);
    let effective_known_at = rehearsal::effective_review_seq(db, ctx, source.known_at, min_seq)?;
    let source_digest = source.digest_at(effective_known_at)?;
    let closing = view
        .intents
        .iter()
        .any(|planned| planned.intent.proposal().class == EntryClass::CLOSING);
    let entries_only_digest = if !closing && view.bank_sources.is_empty() {
        Some(source.entries_only_digest()?)
    } else {
        None
    };
    Ok(Ok(Some(DraftReviewDigest {
        effective_known_at,
        source_digest,
        entries_only_digest,
    })))
}

/// The adjacency witness guards against concurrent writes. It cannot detect
/// a membership lost before we read the draft. Refold the original controls
/// before using the member list, even if it appears empty. A retry can still
/// use retained targets after closure, at the last open prefix, without
/// re-evaluating their availability against today's book.
async fn verify_plan_history<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    view: &DraftView,
) -> Outcome<Option<DraftRehearsalSource>> {
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let request = DraftRehearsalRequest {
        name: view.body.name.clone(),
        known_at: match &view.closed {
            None => db.frontier()?,
            Some(closure) => CommitSeq(closure.recorded_at.0.checked_sub(1).ok_or_else(|| {
                KernelError::Corrupt("draft closure has no source prefix".into())
            })?),
        },
    };
    let (source, original) = match rehearsal::capture_members(db, ctx, book, &request)? {
        Ok(pair) => pair,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if original.vid != view.vid
        || original.body != view.body
        || original.opened_at != view.opened_at
        || original.intents != view.intents
        || original.bank_sources != view.bank_sources
        || original.bank_proposals != view.bank_proposals
    {
        return Err(KernelError::Corrupt(
            "draft membership differs from the retained control history".into(),
        ));
    }
    // Only a nonempty draft has a source suitable for promotion.
    Ok(Ok((!original.intents.is_empty()).then_some(source)))
}

/// Rehearse the retained members of the owner's open draft without appending
/// a Plan record or publishing any entry. Every member runs under its own
/// original capability and must retain its reviewed Entry digest. An empty
/// open draft returns `None`; a closed or drifted draft refuses. To construct
/// dependent retries from original reviewed targets, use [`draft_entries`].
pub async fn preview_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<Option<DraftPreview>> {
    let view = match owned_draft(db, ctx, book, capability, name)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if view.state != DraftState::Open {
        return Ok(Err(not_open(&view.body, view.state, Some(capability))));
    }
    // Admit retained planners before hydrating history. An unchanged
    // capability has already passed current container admission above.
    for planned in &view.intents {
        if &planned.capability != capability
            && let Err(refusal) = crate::policy::current_at(db, book, &planned.capability)?
        {
            return Ok(Err(refusal));
        }
    }
    if view.intents.is_empty() {
        return Ok(verify_plan_history(db, ctx, book, &view)
            .await?
            .map(|_| None));
    }
    Ok(preview_ordered(db, ctx, book, &view, &[], None, None)
        .await?
        .map_err(|refusal| preview_refusal(capability, refusal))
        .map(Some))
}

// A stale settlement diagnostic can reveal a trunk entry and its open
// amount. Keep the typed refusal, but disclose details only to a reader
// authorized for the whole book, including through the embedded API.
fn preview_refusal(capability: &Capability, refusal: Refusal) -> Refusal {
    if capability.holds(Op::Read)
        && fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None).is_ok()
    {
        return refusal;
    }
    Refusal::new(
        refusal.code,
        refusal.exit,
        "the complete draft could not be validated under current authority",
        "plan §15.2 (draft validation at the current book head)",
        "check the retained plans and grants with a whole-book reader before retrying",
    )
}

// An append or promotion also replays retained settlements. The recipient
// of the diagnostic is the current caller, not the original planner whose
// grant was used to evaluate the application.
fn draft_write_refusal(caller: &Capability, refusal: Refusal) -> Refusal {
    if refusal.code == code::OVER_APPLICATION {
        return preview_refusal(caller, refusal);
    }
    refusal
}

/// Original resolved entries retained with the owner's planned requests.
/// Reading them does not rehearse against current availability or reopen a
/// closed draft. They let a dependent request reconstruct the same target on
/// an exact retry; `plan_into_draft` still decides recorded retry versus new
/// append, and revalidates every new append through the ordered pipeline.
///
/// Historical v1/v2 drafts have no complete retained Entry. For those, an
/// open draft must pass the current ordered preview before its targets can be
/// returned. A digest alone is never presented as a reconstructed entry.
pub async fn draft_entries<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<Vec<Entry>> {
    let view = match owned_draft(db, ctx, book, capability, name)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Some(entries) = view
        .intents
        .iter()
        .map(|planned| planned.resolved_entry.clone())
        .collect::<Option<Vec<_>>>()
    {
        return Ok(verify_plan_history(db, ctx, book, &view)
            .await?
            .map(|_| entries));
    }
    if view.state != DraftState::Open {
        return Ok(Err(not_open(&view.body, view.state, Some(capability))));
    }
    Ok(preview_ordered(db, ctx, book, &view, &[], None, None)
        .await?
        .map_err(|refusal| preview_refusal(capability, refusal))
        .map(|preview| {
            preview
                .members
                .into_iter()
                .map(|member| member.entry)
                .collect()
        }))
}

/// Plan `intent` into the open draft `name` (plan §15.2 `plan_in_draft`):
/// rehearse the whole ordered draft through the real batch pipeline, then journal one
/// Plan record. Only the draft's owner plans into it; the intent is the
/// owner's, on trunk, under a key no other intent in the draft holds.
pub async fn plan_into_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    intent: PostIntent,
    req: DraftRequest,
) -> Outcome<DraftPlanned> {
    plan_into_draft_with_source(db, ctx, book, name, intent, req, None).await
}

/// Retain an allocation and the source witness independently of its sealed
/// proposal. The witness must match the preview and every later execution.
pub async fn plan_balance_allocation_into_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    intent: PostIntent,
    req: DraftRequest,
    source: BalanceSource,
) -> Outcome<DraftPlanned> {
    plan_into_draft_with_source(db, ctx, book, name, intent, req, Some(source)).await
}

async fn plan_into_draft_with_source<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    intent: PostIntent,
    req: DraftRequest,
    balance_source: Option<BalanceSource>,
) -> Outcome<DraftPlanned> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if intent.stages_allocation_driver() {
        return Ok(Err(usage(
            "a draft cannot stage an allocation driver intake",
            "cite an existing Workpaper in the ordinary draft allocation intent",
        )));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Plan, name)? {
        return Ok(Err(r));
    }
    let p = intent.proposal();
    if balance_source.is_some() && p.class != EntryClass::ALLOCATION {
        return Ok(Err(usage(
            "a balance source belongs to an Allocation intent",
            "restore the original balance allocation review",
        )));
    }
    if p.principal_ref != req.capability.holder() {
        return Ok(Err(denial(&Denial::NotHolder {
            holder: req.capability.holder(),
            principal: p.principal_ref,
        })));
    }
    if p.book_id != book.book_id || p.branch_id != Id128::TRUNK {
        return Ok(Err(usage(
            "a draft plans intents for this book's trunk",
            "plan the intent with this book's id and the trunk branch",
        )));
    }
    if crate::asset_cost::has_basis(p)
        && let Err(refusal) = crate::asset_cost::authorize(db, book, &req.capability)?
    {
        return Ok(Err(refusal));
    }
    if (p.class == EntryClass::REVALUATION || crate::revaluation::is_source_bound(p))
        && let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)?
    {
        return Ok(Err(refusal));
    }
    // The complete ordered preview proves the class-specific draft
    // admission of Closing, Revaluation and Allocation before journaling.
    if !crate::batch::batchable(p.class)
        && !matches!(
            p.class,
            EntryClass::CLOSING | EntryClass::REVALUATION | EntryClass::ALLOCATION
        )
    {
        return Ok(Err(usage(
            format!(
                "a {} entry cannot join a draft: its promotion is one batch of PostEntry intents",
                p.class.name().unwrap_or("?")
            ),
            "plan compatible posting intents; load migration chunks through their migration run",
        )));
    }
    // Enforce proposal payload reach (accounts, periods, effective dates,
    // classes, ceilings, and operations) prior to observing the draft
    // container (FA-INV-10, bead fa-0hs4.24).
    if let Err(refusal) = crate::post::authorize_request(
        db,
        book,
        &crate::post::PostRequest {
            proposal: p.clone(),
            approvals: intent.approvals().to_vec(),
            capability: req.capability.clone(),
            plan_certificate: None,
        },
        planning_admission(book, name),
    )? {
        return Ok(Err(refusal));
    }
    let view = match transition_view(db, ctx, book, name, &req.capability, Kind::Plan)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let extension = intent_bytes(&intent, &req.capability, None, None)?;
    let mut proposal = record_proposal(
        book,
        &view.body,
        Kind::Plan,
        view.body.owner,
        &p.idempotency_key,
        &req,
        Vec::new(),
        vec![(fa_model::entry::DRAFT_INTENT_EXTENSION, extension)],
    )?;
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the Plan record is not a valid DraftControl entry",
            "plan the intent with `fa draft plan <name> --intent <file>`",
        )));
    }
    let draft = view.vid;
    let evid = record_vid(book, &proposal);
    // A recorded identity is this Plan's retry, or another intent under the
    // same key: judged before rehearsing, which a retry does not repeat, and
    // before the draft's state, so the retry of a Plan recorded before a
    // promotion or discard still returns its record (FA-INV-09).
    // The intent is judged by the kernel's retry law (plan §4.9), never by
    // the record's bytes: a resubmitted intent reseals its text with fresh
    // salts.
    if let Some(planned) = view.intents.iter().find(|i| i.record == evid) {
        let same = planned.capability == req.capability
            && planned.balance_source == balance_source
            && planned.intent.approvals() == intent.approvals()
            && match (
                planned.intent.proposal().semantic_digest(&book.seal_key),
                p.semantic_digest(&book.seal_key),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => planned.intent.proposal().proposal_digest()? == p.proposal_digest()?,
            };
        if !same {
            let row = db
                .vertex(evid)?
                .ok_or_else(|| KernelError::Corrupt("a planned intent's record vanished".into()))?;
            return Ok(Err(conflict_with(&row)));
        }
        return Ok(Ok(DraftPlanned {
            recorded: DraftRecorded {
                draft,
                control_entry: evid,
                recorded_at: planned.recorded_at,
                already_recorded: true,
            },
            plan: None,
        }));
    }
    if view.state != DraftState::Open {
        let mut refusal = not_open(&view.body, view.state, Some(&req.capability));
        // Only unconfined readers may inspect other draft names for guidance.
        if req.capability.branch().is_none()
            && req.capability.holds(Op::Read)
            && let Some(fresh) = fresh_name(db, &ctx.query(), book, name)?
        {
            let command_name = crate::refusal::command_word(&fresh);
            refusal.fix = format!(
                "open `fa draft new {command_name}` and repeat this command with --draft {command_name}"
            );
            refusal = refusal.or_field_change("draft", vec![fresh]);
        }
        return Ok(Err(refusal));
    }
    if let Some(row) = db.vertex(evid)? {
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::DRAFT_CONTROL) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Err(KernelError::Corrupt(format!(
            "draft `{name}` names no Plan record at {:032x}, which is live",
            evid.0
        )));
    }
    if view.held() >= fa_model::limits::MAX_BATCH_ENTRIES {
        return Ok(Err(usage(
            format!(
                "draft `{name}` already holds {} planned members, the most one review can bind",
                view.held()
            ),
            "promote this draft, then plan the rest into a new one",
        )));
    }
    // A successful append returns every resolved member. The current grant
    // must cover them all. An exact retry above only returns its own receipt.
    if let Err(refusal) = admit_retained_members(db, book, &req.capability, &view)? {
        return Ok(Err(refusal));
    }
    // Rehearse (plan §15.3): each member sees its predecessors' effects.
    let plan = match preview_ordered(
        db,
        ctx,
        book,
        &view,
        &[(intent.clone(), &req.capability)],
        None,
        balance_source.as_ref().map(IncomingSource::Balance),
    )
    .await?
    {
        Err(refusal) => return Ok(Err(draft_write_refusal(&req.capability, refusal))),
        Ok(plan) => plan,
    };
    let resolved_entry = &plan
        .members()
        .last()
        .ok_or_else(|| KernelError::Corrupt("a draft preview has no candidate".into()))?
        .entry;
    let reviewed = intent_bytes(
        &intent,
        &req.capability,
        Some(resolved_entry.entry_digest),
        Some(resolved_entry),
    )?;
    let record = match &balance_source {
        Some(source) => batch::balance_plan_bytes(&reviewed, source)?,
        None => reviewed,
    };
    proposal.extensions = vec![(fa_model::entry::DRAFT_INTENT_EXTENSION, record)];
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the reviewed Plan record is not a valid DraftControl entry",
            "reduce the intent's size before planning it into a draft",
        )));
    }
    let basis = balance_source.is_some().then_some(plan.snapshot_seq);
    Ok(
        append_plan_record(db, ctx, book, &req.capability, &view, proposal, basis)
            .await?
            .map(|recorded| DraftPlanned {
                plan: (!recorded.already_recorded).then_some(plan),
                recorded,
            }),
    )
}

/// Publish a single validated Plan under the same authority, membership,
/// identity and optional aggregate witnesses for cash and non-cash inputs.
async fn append_plan_record<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    view: &DraftView,
    proposal: EntryPayload,
    basis: Option<CommitSeq>,
) -> Outcome<DraftRecorded> {
    let draft = view.vid;
    let evid = record_vid(book, &proposal);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(refusal) = witness_fresh_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(r) = witness_open(&txn, db, book, Some(capability), &view.body.name)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(refusal) = witness_membership(&txn, db, book, view)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    if let Some(seq) = basis
        && let Err(refusal) = crate::post::check_aggregate_basis(seq, db.frontier()?)
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    // A sealed statement can fill the entire extension budget. Its root,
    // fragments, outcome and membership edge must share the same birth.
    in_case.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_case, &entry, evid)?;
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.add_edge(edge_id(relation::IN_CASE, evid, draft), evid, draft, vec![]);
    txn.write(db, in_case)?;
    finish(db, ctx, book, txn, &proposal, draft, evid).await
}

/// Discard the open draft `name` (plan §15.2 `DiscardDraft`): its owner, or
/// a reviewer holding `approve`, closes it. Nothing is deleted.
pub async fn discard_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
) -> Outcome<DraftRecorded> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Discard, name)? {
        return Ok(Err(r));
    }
    let view = match transition_view(db, ctx, book, name, &req.capability, Kind::Discard)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if view.state == DraftState::Open
        && let Err(refusal) = verify_plan_history(db, ctx, book, &view).await?
    {
        return Ok(Err(refusal));
    }
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::Discard,
        req.capability.holder(),
        &[],
        &req,
        Vec::new(),
        Vec::new(),
    )?;
    let draft = view.vid;
    let evid = record_vid(book, &proposal);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let previous = match witness_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        Ok(previous) => previous,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = previous {
        txn.abort();
        return Ok(
            recorded_or_conflict(db, book, &row, &proposal)?.map(|recorded_at| DraftRecorded {
                draft,
                control_entry: evid,
                recorded_at,
                already_recorded: true,
            }),
        );
    }
    if view.state != DraftState::Open {
        txn.abort();
        return Ok(Err(not_open(&view.body, view.state, Some(&req.capability))));
    }
    if let Err(r) = witness_open(&txn, db, book, Some(&req.capability), name)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(refusal) = witness_membership(&txn, db, book, &view)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.compare_and_set_vertex_property(
        draft,
        property::STATE,
        Some(DraftState::Open.scalar()),
        DraftState::Discarded.scalar(),
        WriteMismatchPolicy::AbortWrite,
    );
    in_case.add_edge(edge_id(relation::IN_CASE, evid, draft), evid, draft, vec![]);
    txn.write(db, in_case)?;
    finish(db, ctx, book, txn, &proposal, draft, evid).await
}

/// The batch key of a draft's promotion: one promotion per draft.
fn promotion_key(draft: VId) -> Vec<u8> {
    domain_digest(PROMOTION_KEY_DOMAIN, &[&draft.0.to_le_bytes()]).to_vec()
}

/// Promote the open draft `name` (plan §15.2 `PromoteDraft`): replay every
/// planned intent to trunk in one batch, in planning order, with the
/// Promote record, the `state` move and an `IN_CASE` edge from each
/// promoted entry, all in one commit. The promoter holds `approve` and is
/// not the draft's owner; each intent is admitted again, under its
/// planner's capability, against current trunk. Any refusal promotes
/// nothing. A promoted draft's retry is its recorded promotion.
pub async fn promote_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
) -> Outcome<DraftPromoted> {
    promote_draft_in(db, ctx, book, name, req, None, None).await
}

/// Promote only the exact prefix and ordered draft controls that were
/// reviewed. The digest is a precondition, never a grant of authority.
pub async fn promote_reviewed_draft<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
    expected_source: [u8; 32],
) -> Outcome<DraftPromoted> {
    promote_draft_in(db, ctx, book, name, req, None, Some(expected_source)).await
}

pub(crate) async fn promote_draft_for_close<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
    completion: &crate::close_run::TaskCompletion,
) -> Outcome<DraftPromoted> {
    promote_draft_in(db, ctx, book, name, req, Some(completion), None).await
}

async fn promote_draft_in<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: DraftRequest,
    completion: Option<&crate::close_run::TaskCompletion>,
    expected_source: Option<[u8; 32]>,
) -> Outcome<DraftPromoted> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Promote, name)? {
        return Ok(Err(r));
    }
    // An approver confined to the draft's accounts reads no whole book, and may
    // promote what they reviewed by the digest of the draft's own entries. Any
    // other digest gets the read refusal below. Without that read the caller
    // learns nothing of a draft it may not promote: a name the book lacks, and
    // an entry outside the caller's accounts, are refused as the read is.
    let unread = if expected_source.is_some() {
        match crate::policy::admit_reads(db, book, req.capability.holder(), &req.capability)? {
            Ok(reads) => reads.whole_book(db.frontier()?).err(),
            Err(refusal) => Some(refusal),
        }
    } else {
        None
    };
    let whole_book_reader = expected_source.is_some() && unread.is_none();
    // Current authority comes before the lookup, so a revoked approver can't
    // tell a draft from a missing name either.
    let promoter_current = match crate::policy::current_at(db, book, &req.capability)? {
        Ok(current) => current,
        Err(r) => return Ok(Err(r)),
    };
    let view = match transition_view(db, ctx, book, name, &req.capability, Kind::Promote)? {
        Ok(view) => view,
        Err(refusal) => {
            return Ok(Err(match &unread {
                Some(unread) if refusal.code == code::DRAFT_UNKNOWN => unread.clone(),
                _ => refusal,
            }));
        }
    };
    let closing = view
        .intents
        .iter()
        .any(|planned| planned.intent.proposal().class == EntryClass::CLOSING);
    let promoter_scope = crate::policy::account_scope(db, book, &promoter_current)?;
    if view.intents.is_empty() {
        if let Err(d) = fa_policy::reach(
            &req.capability,
            &fa_policy::Reach::whole_book(false),
            promoter_scope.as_ref(),
        )
        .and_then(|()| fa_policy::require_class(&req.capability, None))
        {
            return Ok(Err(denial(&d)));
        }
    } else {
        // Promotion stays fail-closed unless the promoting Human capability
        // covers the union of all accounts, periods, effective dates, classes,
        // and amount ceilings across every proposal in the DraftSet on Trunk
        // (FA-INV-10, bead fa-0hs4.24).
        for (index, planned) in view.intents.iter().enumerate() {
            let prop = planned.intent.proposal();
            let leg_tuples: Vec<(fa_money::UnitId, i128)> = prop
                .legs
                .iter()
                .map(|leg| (leg.amount.unit, leg.amount.mantissa))
                .collect();
            if let Err(d) = fa_policy::admit_base_for_post(
                &req.capability,
                &Intent {
                    principal: req.capability.holder(),
                    trunk: true,
                    op: Op::Approve,
                    book: book.book_id,
                    legs: &leg_tuples,
                },
            )
            .and_then(|()| fa_policy::require_class(&req.capability, Some(prop.class)))
            .and_then(|()| {
                crate::policy::payload_reach_in_branch(
                    &req.capability,
                    book,
                    prop,
                    promoter_scope.as_ref(),
                    Id128::TRUNK,
                )
            }) {
                return Ok(Err(match &unread {
                    Some(unread) => unread.clone(),
                    None => crate::policy::refusal_in(book, &d).at("member", index),
                }));
            }
            if prop.class == EntryClass::ALLOCATION {
                let basis = match crate::allocation::admit(prop) {
                    Ok(Some(basis)) => basis,
                    Ok(None) => return Err(KernelError::Corrupt("allocation has no basis".into())),
                    Err(refusal) => return Ok(Err(refusal.at("member", index))),
                };
                if let Err(refusal) = crate::allocation::admit_target_scope(
                    book,
                    &basis,
                    prop,
                    &req.capability,
                    promoter_scope.as_ref(),
                    Id128::TRUNK,
                ) {
                    return Ok(Err(match &unread {
                        Some(unread) => unread.clone(),
                        None => refusal.at("member", index),
                    }));
                }
            }
        }
    }
    if closing {
        if let Err(d) = fa_policy::require(
            &req.capability,
            Op::Close,
            "promoting a year-end closing draft",
        )
        .and_then(|()| fa_policy::reach(&req.capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(denial(&d)));
        }
        let [planned] = view.intents.as_slice() else {
            return Ok(Err(crate::closing::draft_scope_refusal()));
        };
        if let Err(d) =
            crate::policy::payload_reach(&req.capability, book, planned.intent.proposal(), None)
        {
            return Ok(Err(denial(&d)));
        }
    }
    if view.state == DraftState::Discarded {
        return Ok(Err(not_open(&view.body, view.state, Some(&req.capability))));
    }
    let admission = Admission::Promote(Promoting {
        closing_authorized: closing,
        branch: fa_model::draft_branch(book.book_id, name),
    });
    // A fresh publication needs every planner's current permission. An
    // exact retry only verifies the original source and returns its receipt.
    if view.state == DraftState::Open {
        for (index, planned) in view.intents.iter().enumerate() {
            if let Err(refusal) = admit_draft_member(
                db,
                book,
                admission,
                &planned.capability,
                planned.intent.proposal(),
                planned.intent.approvals(),
            )? {
                return Ok(Err(refusal.at("member", index)));
            }
        }
    }
    let source = match verify_plan_history(db, ctx, book, &view).await? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(None) if !view.bank_proposals.is_empty() => {
            return Ok(Err(usage(
                format!(
                    "draft `{name}` posts nothing: it proposes bank matches, which take effect when a second person confirms them"
                ),
                "find them under open_proposals in `fa bank match --import <manifest-oid>`, whose confirmation_command confirms one; to withdraw them, discard the draft",
            )));
        }
        Ok(None) => {
            return Ok(Err(usage(
                format!("draft `{name}` has no planned intent to promote"),
                "plan intents into it with `fa draft plan <name> --intent <file>`, or discard it",
            )));
        }
        Ok(Some(source)) => source,
    };
    if let Some(expected) = expected_source {
        let min_seq = source
            .plans
            .last()
            .map_or(source.open.recorded_at, |p| p.recorded_at);
        let effective_seq = rehearsal::effective_review_seq(db, ctx, source.known_at, min_seq)?;
        let entries_only = source.entries_only_digest()?;
        let matched_entries_only = expected == entries_only;
        if matched_entries_only {
            if closing || !view.bank_sources.is_empty() {
                return Ok(Err(Refusal::new(
                    code::PLAN_INVALIDATED,
                    exit::CONFLICT,
                    format!(
                        "draft `{name}` contains a Closing entry or bank statement and requires the whole-book source_digest, not the draft-entries-only digest"
                    ),
                    "plan §15.2 / fa-r8zg.43 (Closing and bank drafts bind the full trunk position)",
                    "review the draft with whole-book read authority and pass the whole-book --expect-source digest",
                )));
            }
        } else {
            if !whole_book_reader {
                // Re-run the whole-book read check to emit the exact typed
                // capability denial for a scoped caller passing a non-entries-only digest.
                let reads = match crate::policy::admit_reads(
                    db,
                    book,
                    req.capability.holder(),
                    &req.capability,
                )? {
                    Ok(reads) => reads,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if let Err(refusal) = reads.whole_book(db.frontier()?) {
                    return Ok(Err(refusal));
                }
            }
            let mut matched_whole_book = source.digest_at(effective_seq)? == expected;
            if !matched_whole_book {
                // Also accept a review digest stamped on a trailing housekeeping
                // sequence in `(effective_seq, source.known_at]` (zero substantive
                // commits landed between `effective_seq` and `source.known_at`).
                for raw_seq in (effective_seq.0 + 1)..=source.known_at.0 {
                    if source.digest_at(CommitSeq(raw_seq))? == expected {
                        matched_whole_book = true;
                        break;
                    }
                }
            }
            if !matched_whole_book {
                let message =
                    rehearsal::stale_review_diagnostic(db, ctx, &source, effective_seq, expected)?;
                return Ok(Err(Refusal::new(
                    code::PLAN_INVALIDATED,
                    exit::CONFLICT,
                    message,
                    "plan §15.2 (the complete reviewed draft at its original prefix)",
                    "inspect the draft state with `fa draft show` and review the current open draft again before selecting its source_digest",
                )));
            }
        }
    }
    match (view.state, &view.closed) {
        (DraftState::Promoted, Some(closure)) => {
            if completion.is_some() {
                return Ok(Err(usage(
                    "the draft was already promoted outside this close task",
                    "inspect the original promotion; a close receipt cannot be attached after its effect",
                )));
            }
            let Some((outcome, entries)) = closure.promoted.clone() else {
                return Err(KernelError::Corrupt(format!(
                    "promoted draft `{name}` has no recorded promotion outcome"
                )));
            };
            return Ok(Ok(DraftPromoted {
                draft: view.vid,
                control_entry: closure.record,
                outcome,
                entries,
                periods: Vec::new(),
                recorded_at: closure.recorded_at,
                already_recorded: true,
            }));
        }
        (DraftState::Open, _) => {}
        (state, _) => return Ok(Err(not_open(&view.body, state, Some(&req.capability)))),
    }
    let members: Vec<PostIntent> = view.intents.iter().map(|i| i.intent.clone()).collect();
    let capabilities: Vec<Capability> = view.intents.iter().map(|i| i.capability.clone()).collect();
    let batch = match PostBatch::for_draft(promotion_key(view.vid), members) {
        Ok(b) => b,
        Err(e) => {
            return Ok(Err(usage(
                format!("draft `{name}` does not form one batch: {e}"),
                "discard the draft and plan its intents into a new one",
            )));
        }
    };
    let mut staged =
        match correction::stage(db, ctx, book, &capabilities, &batch, admission, &view)? {
            Err(refusal) => return Ok(Err(draft_write_refusal(&req.capability, refusal))),
            Ok(staged) => staged,
        };
    if let Err(refusal) = check_resolved_members(name, &view.intents, &staged.entries) {
        staged.abort();
        return Ok(Err(refusal));
    }
    // The promoter's authority, including the Close permission admitted
    // above for a singleton closing, is witnessed in the promotion's own
    // transaction, as is the draft's Open state.
    if let Err(r) = capability_witness(staged.txn(), db, book, &req.capability)? {
        staged.abort();
        return Ok(Err(r));
    }
    if let Err(r) = witness_open(staged.txn(), db, book, Some(&req.capability), name)? {
        staged.abort();
        return Ok(Err(r));
    }
    if let Err(refusal) = witness_membership(staged.txn(), db, book, &view)? {
        staged.abort();
        return Ok(Err(refusal));
    }
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::Promote,
        req.capability.holder(),
        &[],
        &req,
        vec![TypedRef::Vertex(staged.outcome)],
        Vec::new(),
    )?;
    let evid = record_vid(book, &proposal);
    let (txn, _) = staged.parts()?;
    if let Err(refusal) = witness_fresh_record(txn, db, ctx, book, &proposal, evid).await? {
        staged.abort();
        return Ok(Err(refusal));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let draft = view.vid;
    let mirrors = entry_mirrors(&entry)?;
    let promoted_entries = staged.entries.clone();
    let (txn, tracker) = staged.parts()?;
    tracker.create_vertex(relation::IN_CASE, evid, 1, &mirrors);
    tracker.set_vertex_property(
        relation::IN_CASE,
        draft,
        property::STATE,
        Some(DraftState::Open.scalar()),
        Some(DraftState::Promoted.scalar()),
    );
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(evid, vec![label::ENTRY], mirrors);
    crate::outcome::stage_control_tracked(&mut in_case, tracker, relation::IN_CASE, &entry, evid)?;
    in_case.compare_and_set_vertex_property(
        draft,
        property::STATE,
        Some(DraftState::Open.scalar()),
        DraftState::Promoted.scalar(),
        WriteMismatchPolicy::AbortWrite,
    );
    tracker.add_edge(relation::IN_CASE, &[]);
    in_case.add_edge(edge_id(relation::IN_CASE, evid, draft), evid, draft, vec![]);
    for promoted in &promoted_entries {
        let v = promoted.vid;
        tracker.add_edge(relation::IN_CASE, &[]);
        in_case.add_edge(edge_id(relation::IN_CASE, v, draft), v, draft, vec![]);
    }
    txn.write(db, in_case)?;
    if let Some(completion) = completion
        && let Err(refusal) =
            completion.stage(txn, tracker, db, ctx, book, (evid, Some(&promoted_entries)))?
    {
        staged.abort();
        return Ok(Err(refusal));
    }
    if let Err(d) = fa_policy::current(&req.capability, db.frontier()?) {
        staged.abort();
        return Ok(Err(denial(&d)));
    }
    let posted = match staged
        .commit(db, ctx, book, &capabilities, &batch, admission)
        .await?
    {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(posted) => posted,
    };
    Ok(Ok(DraftPromoted {
        draft,
        control_entry: evid,
        outcome: posted.outcome,
        entries: posted.entries,
        periods: posted.periods,
        recorded_at: posted.recorded_at,
        already_recorded: posted.already_recorded,
    }))
}

/// The CloseRun coordinator has already admitted current whole-book Read
/// and Close authority before asking for the original complete draft source.
pub(crate) fn capture_close_source<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &DraftRehearsalRequest,
) -> Outcome<(DraftRehearsalSource, DraftView)> {
    rehearsal::capture(db, cx, book, request)
}

/// Admit and read the draft `name` (`FA-INV-10`, bead `fa-0hs4.24`).
///
/// Unscoped `Read` capabilities inspect any draft in the book; a capability
/// confined by `branch = Draft(id)` inspects only its holder's named draft
/// (unless it also holds `approve`), even when narrowed by `accounts`,
/// `periods`, `effective`, or `classes` caveats.
pub fn read_draft_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<Option<DraftView>> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(d) = fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        Op::Read,
        book.book_id,
        fa_model::draft_branch(book.book_id, name),
    ) {
        return Ok(Err(denial(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    // Ownership is authorization metadata on the exact admitted container.
    // Resolve it before traversing or decoding any private member history,
    // including state and corruption diagnostics from an unowned draft.
    let Some((row, body)) = draft_header(db, cx, draft_vid(book.book_id, name))? else {
        return Ok(Ok(None));
    };
    if !draft_visible_to(capability, body.owner) {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!(
                "a confined draft capability inspects only its holder's draft `{name}` unless it also grants approve"
            ),
            "plan §15.2 (a draft is its owner's intent log)",
            "open or inspect your own draft",
        )));
    }
    Ok(Ok(Some(view_of(db, cx, &row, body)?)))
}

/// Admit and list drafts visible to `capability` (`FA-INV-10`, bead `fa-0hs4.24`).
///
/// When `capability` carries `branch = Draft(id)`, performs a single `O(1)`
/// point lookup on that draft container and never scans or filters other drafts
/// in the book. Unbranched capabilities require whole-book `Read` reach.
pub fn list_drafts_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<Vec<DraftView>> {
    if let Some(branch) = capability.branch().filter(|b| *b != Id128::TRUNK) {
        if let Err(d) = fa_policy::admit_draft_container(
            capability,
            capability.holder(),
            Op::Read,
            book.book_id,
            branch,
        ) {
            return Ok(Err(denial(&d)));
        }
        if let Err(r) = crate::policy::current_at(db, book, capability)? {
            return Ok(Err(r));
        }
        let vid = VId(u128::from_be_bytes(branch.0));
        let Some((row, body)) = draft_header(db, cx, vid)? else {
            return Ok(Ok(Vec::new()));
        };
        // A hidden draft's member records and state must remain unobserved,
        // even when one of those records is corrupt. Container ownership is
        // sufficient to decide whether the complete view may be loaded.
        if body.book_id != book.book_id {
            return Ok(Ok(Vec::new()));
        }
        if !draft_visible_to(capability, body.owner) {
            return Ok(Ok(Vec::new()));
        }
        return Ok(Ok(vec![view_of(db, cx, &row, body)?]));
    }
    if let Err(d) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    {
        return Ok(Err(denial(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    Ok(Ok(list_drafts(db, cx, book)?))
}

/// The draft `name` as its records state it at the head.
pub fn read_draft<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    name: &str,
) -> Result<Option<DraftView>, KernelError> {
    draft_header(db, cx, draft_vid(book.book_id, name))?
        .map(|(row, body)| view_of(db, cx, &row, body))
        .transpose()
}

/// Every draft of the book, by opening sequence.
pub fn list_drafts<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
) -> Result<Vec<DraftView>, KernelError> {
    let mut out = Vec::new();
    for row in crate::op_witness::vertices(db)? {
        if row.labels.contains(&label::DRAFT_SET) {
            let body = draft_row_body(&row)?;
            if body.book_id == book.book_id {
                out.push(view_of(db, cx, &row, body)?);
            }
        }
    }
    out.sort_by_key(|v| (v.opened_at, v.vid.0));
    Ok(out)
}

fn view_of<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    row: &VertexRow,
    body: DraftBody,
) -> Result<DraftView, KernelError> {
    let draft = row.vid;
    let state = DraftState::from_scalar(prop(row, property::STATE))
        .ok_or_else(|| KernelError::Corrupt(format!("draft {:032x} state mirror", draft.0)))?;
    let seq = db.frontier()?;
    let mut intents = Vec::new();
    let mut bank_sources = Vec::new();
    let mut bank_proposals = Vec::new();
    let mut opened_at = None;
    let mut closed = None;
    for src_vid in db.in_neighbours_at(draft, relation::IN_CASE, seq)? {
        if db
            .edge_at(edge_id(relation::IN_CASE, src_vid, draft), seq)?
            .is_none()
        {
            continue;
        }
        let Some(src) = db.vertex_at(src_vid, seq)? else {
            continue;
        };
        if !src.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &src, seq)?;
        let recorded_at = src.created_at;
        if entry.proposal.class != EntryClass::DRAFT_CONTROL {
            // A promoted entry: listed by its promotion's outcome.
            continue;
        }
        if !crate::outcome::verify_control_recorded(db, &src, &entry)?
            || entry.proposal.book_id != body.book_id
            || entry.proposal.origin
                != (EntryOrigin::Control {
                    control_kind: ControlKind::DRAFT_TRANSITION,
                    spec_body_digest: body.digest()?,
                })
        {
            return Err(KernelError::Corrupt(format!(
                "draft record {:032x} does not retain its original lifecycle outcome",
                src_vid.0
            )));
        }
        let Some(ControlPayload::LifecycleTransition {
            object_ref,
            from,
            to,
            proof_refs,
            ..
        }) = &entry.proposal.control
        else {
            return Err(KernelError::Corrupt(format!(
                "draft record {:032x} carries no LifecycleTransition",
                src_vid.0
            )));
        };
        if *object_ref != draft {
            continue;
        }
        let open = DraftState::Open.tag();
        match (*from, *to) {
            (0, t) if t == open => opened_at = Some(recorded_at),
            (f, t) if f == open && t == open => {
                let Some((_, ext)) = entry
                    .proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::DRAFT_INTENT_EXTENSION)
                else {
                    return Err(KernelError::Corrupt(format!(
                        "draft Plan record {:032x} carries no intent",
                        src_vid.0
                    )));
                };
                let decoded = decode_plan_record(ext)?;
                let bank_records = match decoded.kind {
                    Kind::PlanBank => Some(&mut bank_sources),
                    Kind::PlanBankMatch => Some(&mut bank_proposals),
                    _ => None,
                };
                if let Some(records) = bank_records {
                    if entry.proposal.principal_ref != body.owner {
                        return Err(KernelError::Corrupt("wrong draft bank record owner".into()));
                    }
                    records.push(DraftSourceRecord {
                        entry_ref: entry.entry_ref(src_vid),
                        recorded_at,
                    });
                }
                for (intent, capability, resolved_entry_digest, resolved_entry) in decoded.members {
                    intents.push(PlannedIntent {
                        record: src_vid,
                        recorded_at,
                        intent,
                        capability,
                        resolved_entry_digest,
                        resolved_entry,
                        balance_source: decoded.balance_source.clone(),
                    });
                }
            }
            (f, t)
                if f == open
                    && (t == DraftState::Promoted.tag() || t == DraftState::Discarded.tag()) =>
            {
                let promoted = if t == DraftState::Promoted.tag() {
                    let Some(TypedRef::Vertex(outcome)) = proof_refs.first() else {
                        return Err(KernelError::Corrupt(format!(
                            "draft Promote record {:032x} names no outcome",
                            src_vid.0
                        )));
                    };
                    let Some((body, _)) = read_outcome(db, cx, *outcome)? else {
                        return Err(KernelError::Corrupt(format!(
                            "draft Promote record {:032x} names a missing outcome",
                            src_vid.0
                        )));
                    };
                    Some((*outcome, body.entries))
                } else {
                    None
                };
                if closed.is_some() || state.tag() != t {
                    return Err(KernelError::Corrupt(
                        "draft closure disagrees with its recorded state".into(),
                    ));
                }
                closed = Some(DraftClosure {
                    record: src_vid,
                    recorded_at,
                    by: entry.proposal.principal_ref,
                    promoted,
                });
            }
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "draft record {:032x} names transition {from} -> {to}",
                    src_vid.0
                )));
            }
        }
    }
    // This sort must stay stable: members of a v4 batch share the record
    // and sequence, and their authenticated inner order is their execution order.
    intents.sort_by_key(|i| (i.recorded_at, i.record.0));
    bank_sources.sort_by_key(|record| record.recorded_at);
    bank_proposals.sort_by_key(|record| record.recorded_at);
    // The row's own created_at starts its current version, which a
    // promotion or discard moves; the Open record is the draft's birth.
    let opened_at = opened_at.ok_or_else(|| {
        KernelError::Corrupt(format!("draft {:032x} has no Open record", draft.0))
    })?;
    if state != DraftState::Open && closed.is_none() {
        return Err(KernelError::Corrupt(
            "closed draft has no closing control".into(),
        ));
    }
    let view = DraftView {
        vid: draft,
        body,
        state,
        opened_at,
        intents,
        bank_sources,
        bank_proposals,
        closed,
    };
    correction::validate_view(&view)?;
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_membership_witness_rejects_both_preexisting_and_concurrent_appends() {
        use asupersync::runtime::RuntimeBuilder;
        use fa_model::{SealKey, SymbolTable};
        use fa_money::UnitRegistry;
        use fa_time::FiscalCalendar;
        use fgdb::DatabaseKeys;
        use fgdb_types::ids::DatabaseSecurityNamespaceId;

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open_memory(
                &ctx.commit(),
                DatabaseKeys::new([211; 32], DatabaseSecurityNamespaceId([212; 32]), [213; 32]),
            ))
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let book = BookContext {
            book_id: Id128([214; 16]),
            calendar: FiscalCalendar::monthly("draft-membership", 1, 1).unwrap(),
            units: units.clone(),
            seal_key: SealKey([215; 32]),
            symbols: SymbolTable::compiled(),
        };
        let spec = crate::BookSpec {
            book_id: book.book_id,
            name: "Concurrent draft membership".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: book.calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        runtime
            .block_on(crate::create_book(
                &mut db,
                &ctx,
                &spec,
                &units,
                &book.symbols,
            ))
            .unwrap();
        let capability = Capability::embedded(VId(7), &["read", "post"]).unwrap();
        let request = DraftRequest {
            capability: capability.clone(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            description: Erasable::seal(
                &"draft membership".to_string(),
                None,
                &book.seal_key,
                [1; 32],
                [2; 24],
            ),
        };
        runtime
            .block_on(open_draft(&mut db, &ctx, &book, "race", request.clone()))
            .unwrap()
            .unwrap();
        let original = read_draft(&db, &ctx.query(), &book, "race")
            .unwrap()
            .unwrap();
        let planned = |key: &[u8]| {
            let mut proposal = codec_intent().proposal().clone();
            proposal.book_id = book.book_id;
            proposal.idempotency_key = key.to_vec();
            let intent = PostIntent::new(proposal, Vec::new()).unwrap();
            // This is the authentic historical V1 Plan representation; only
            // its membership, never the hypothetical accounting, is published.
            let proposal = record_proposal(
                &book,
                &original.body,
                Kind::Plan,
                capability.holder(),
                key,
                &request,
                Vec::new(),
                vec![(
                    fa_model::entry::DRAFT_INTENT_EXTENSION,
                    intent_bytes(&intent, &capability, None, None).unwrap(),
                )],
            )
            .unwrap();
            let vid = record_vid(&book, &proposal);
            let entry = proposal.seal(Vec::new(), None).unwrap();
            let mut writes = WriteBatch::new(relation::IN_CASE);
            writes.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry).unwrap());
            writes.add_edge(
                edge_id(relation::IN_CASE, vid, original.vid),
                vid,
                original.vid,
                vec![],
            );
            (vid, writes)
        };
        let (_, first) = planned(b"first");
        runtime.block_on(db.write(&ctx.commit(), first)).unwrap();
        let txn = db.begin(&ctx.txn()).unwrap();
        // The append happened before this transaction's basis: witnessing the
        // new adjacency without comparing its contents would miss this case.
        let refused = witness_membership(&txn, &db, &book, &original)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::CONFLICT);
        txn.abort();

        let reviewed = read_draft(&db, &ctx.query(), &book, "race")
            .unwrap()
            .unwrap();
        let mut pending = db.begin(&ctx.txn()).unwrap();
        witness_membership(&pending, &db, &book, &reviewed)
            .unwrap()
            .unwrap();
        let (candidate, writes) = planned(b"candidate");
        pending.write(&mut db, writes).unwrap();
        let (_, concurrent) = planned(b"concurrent");
        runtime
            .block_on(db.write(&ctx.commit(), concurrent))
            .unwrap();
        let head = db.frontier().unwrap();
        assert!(matches!(
            runtime.block_on(pending.commit(&mut db, &ctx.commit())),
            Err(WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ));
        assert_eq!(db.frontier().unwrap(), head);
        assert!(db.vertex(candidate).unwrap().is_none());
    }

    pub(super) fn codec_intent() -> PostIntent {
        use fa_model::{LegPayload, Oid, SealKey};
        use fa_money::{Amount, Side, UnitRegistry};

        let unit = UnitRegistry::with_defaults().lookup("USD").unwrap();
        let legs = vec![
            LegPayload::simple(Side::Debit, VId(1), Amount::new(unit, 100)),
            LegPayload::simple(Side::Credit, VId(2), Amount::new(unit, 100)),
        ];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: Id128([7; 16]),
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &"retained draft codec".to_string(),
                None,
                &SealKey([1; 32]),
                [2; 32],
                [3; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: b"retained-entry".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([4; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        PostIntent::new(proposal, Vec::new()).unwrap()
    }

    #[test]
    fn draft_intent_versions_keep_canonical_bytes_and_v3_deduplicates_exact_entries() {
        let intent = codec_intent();
        let capability = Capability::embedded(VId(7), &["post"]).unwrap();
        let entry = intent.proposal().clone().seal(Vec::new(), None).unwrap();
        for version in [1, 2, 3] {
            let digest = (version >= 2).then_some(entry.entry_digest);
            let resolved = (version == 3).then_some(&entry);
            let bytes = intent_bytes(&intent, &capability, digest, resolved).unwrap();
            assert_eq!(&bytes[..2], &u16::to_le_bytes(version));
            let (read_intent, read_cap, read_digest, read_entry) = decode_intent(&bytes).unwrap();
            assert_eq!(read_intent, intent);
            assert_eq!(read_cap, capability);
            assert_eq!(read_digest, digest);
            assert_eq!(read_entry.as_ref(), resolved);
            assert_eq!(
                intent_bytes(&read_intent, &read_cap, read_digest, read_entry.as_ref()).unwrap(),
                bytes
            );
            if version == 3 {
                let old = intent_bytes(&intent, &capability, digest, None).unwrap();
                assert_eq!(bytes.len(), old.len() + 4);
                assert_eq!(&bytes[bytes.len() - 4..], &[0; 4]);
            }
        }
    }

    #[test]
    fn retained_draft_entry_codec_rejects_tampering_noncanonical_and_unrelated_entries() {
        let original = codec_intent();
        let capability = Capability::embedded(VId(7), &["post"]).unwrap();
        let intent = PostIntent::new(
            crate::limit::balancing_proposal(original.proposal().clone(), 1).unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut proposal = intent.proposal().clone();
        for leg in &mut proposal.legs {
            leg.amount.mantissa = 40;
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        let entry = proposal.seal(Vec::new(), None).unwrap();
        let bytes =
            intent_bytes(&intent, &capability, Some(entry.entry_digest), Some(&entry)).unwrap();
        let decoded = decode_intent(&bytes).unwrap();
        assert_eq!(decoded.3.as_ref(), Some(&entry));
        assert_eq!(
            intent_bytes(&decoded.0, &decoded.1, decoded.2, decoded.3.as_ref()).unwrap(),
            bytes
        );
        for end in 0..bytes.len() {
            assert!(decode_intent(&bytes[..end]).is_err(), "truncation at {end}");
        }
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(decode_intent(&changed).is_err());
        let encode_raw = |digest: [u8; 32], resolved: &[u8]| {
            let mut w = Writer::new();
            w.u16(3)
                .bytes(&intent.canonical_bytes().unwrap())
                .bytes(&capability.canonical_bytes().unwrap())
                .fixed(&digest)
                .bytes(resolved);
            w.finish().unwrap()
        };
        assert!(decode_intent(&encode_raw([0; 32], &entry.encode().unwrap())).is_err());
        assert!(decode_intent(&encode_raw(entry.entry_digest, &[])).is_err());
        let duplicate = intent.proposal().clone().seal(Vec::new(), None).unwrap();
        assert!(
            decode_intent(&encode_raw(
                duplicate.entry_digest,
                &duplicate.encode().unwrap()
            ))
            .is_err()
        );
        let mut unrelated = entry.proposal.clone();
        unrelated.idempotency_key = b"different-request".to_vec();
        let unrelated = unrelated.seal(Vec::new(), None).unwrap();
        assert!(
            decode_intent(&encode_raw(
                unrelated.entry_digest,
                &unrelated.encode().unwrap()
            ))
            .is_err()
        );
    }

    #[test]
    fn draft_bodies_round_trip_and_bind_every_field() {
        let body = DraftBody {
            book_id: Id128([7; 16]),
            name: "close-03".into(),
            owner: VId(42),
        };
        let bytes = body.canonical_bytes().unwrap();
        assert_eq!(DraftBody::decode(&bytes).unwrap(), body);
        for end in 0..bytes.len() {
            assert!(DraftBody::decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(DraftBody::decode(&trailing).is_err());
        let renamed = DraftBody {
            name: "close-04".into(),
            ..body.clone()
        };
        assert_ne!(renamed.digest().unwrap(), body.digest().unwrap());
        assert_ne!(renamed.vid(), body.vid());
        let reowned = DraftBody {
            owner: VId(43),
            ..body.clone()
        };
        assert_ne!(reowned.digest().unwrap(), body.digest().unwrap());
        assert_eq!(reowned.vid(), body.vid(), "one draft per name in a book");
    }

    #[test]
    fn record_keys_separate_kinds_drafts_and_intents_within_the_key_bound() {
        let a = VId(1);
        let b = VId(2);
        let keys = [
            record_key(Kind::Open, a, &[]),
            record_key(Kind::Plan, a, b"k1"),
            record_key(Kind::Plan, a, b"k2"),
            record_key(Kind::Plan, b, b"k1"),
            record_key(Kind::PlanBank, a, b"k1"),
            record_key(Kind::PlanBankMatch, a, b"k1"),
            record_key(Kind::Promote, a, &[]),
            record_key(Kind::Discard, a, &[]),
        ];
        for (i, k) in keys.iter().enumerate() {
            assert!(k.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES);
            for other in &keys[i + 1..] {
                assert_ne!(k, other);
            }
        }
        assert_ne!(promotion_key(a), promotion_key(b));
    }

    #[test]
    fn draft_states_round_trip_through_their_scalars() {
        for s in [
            DraftState::Open,
            DraftState::Promoted,
            DraftState::Discarded,
        ] {
            assert_eq!(DraftState::from_scalar(Some(&s.scalar())), Some(s));
        }
        assert_eq!(
            DraftState::from_scalar(Some(&CanonicalScalar::Int(0))),
            None
        );
        assert_eq!(DraftState::from_scalar(None), None);
    }

    struct ScopedDraftFixture {
        runtime: asupersync::runtime::Runtime,
        root: asupersync::Cx,
        db: Database<fgdb::MemVfs>,
        book: BookContext,
        usd: fa_money::UnitId,
        evidence: fa_model::entry::EvidenceRef,
    }

    impl ScopedDraftFixture {
        const AGENT: VId = VId(71);
        const APPROVER: VId = VId(72);
        const OWNER: VId = VId(1);

        fn new() -> Self {
            use asupersync::runtime::RuntimeBuilder;
            use fa_model::{AccountType, SealKey, SymbolTable};
            use fa_money::UnitRegistry;
            use fa_time::{FiscalCalendar, PeriodTransition};
            use fgdb::DatabaseKeys;
            use fgdb_types::ids::DatabaseSecurityNamespaceId;

            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let mut db = runtime
                .block_on(Database::open_memory(
                    &ctx.commit(),
                    DatabaseKeys::new([191; 32], DatabaseSecurityNamespaceId([192; 32]), [193; 32]),
                ))
                .unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let book = BookContext {
                book_id: Id128([194; 16]),
                calendar: FiscalCalendar::monthly("scoped-draft-test", 1, 1).unwrap(),
                units: units.clone(),
                seal_key: SealKey([195; 32]),
                symbols: SymbolTable::compiled(),
            };
            let spec = crate::BookSpec {
                book_id: book.book_id,
                name: "Scoped Draft Authority".into(),
                base_unit: usd,
                calendar: book.calendar.clone(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            };
            runtime
                .block_on(crate::create_book(
                    &mut db,
                    &ctx,
                    &spec,
                    &units,
                    &book.symbols,
                ))
                .unwrap();
            let desc = Erasable::seal(
                &"scoped draft setup".to_string(),
                None,
                &book.seal_key,
                [11; 32],
                [12; 24],
            );
            let accounts = [
                ("1000", AccountType::ASSET),
                ("4000", AccountType::REVENUE),
                ("5000", AccountType::EXPENSE),
            ]
            .into_iter()
            .map(|(code, kind)| crate::AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: kind.0,
                normal_balance: u8::from(kind == AccountType::REVENUE),
                is_leaf: true,
                unit_policy: crate::UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            })
            .collect::<Vec<_>>();
            runtime
                .block_on(crate::install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &accounts,
                    Self::OWNER,
                    DateDay::from_ymd(2026, 3, 1).unwrap(),
                    b"scoped-chart",
                    desc.clone(),
                    &Capability::embedded(Self::OWNER, &["schema_change"]).unwrap(),
                ))
                .unwrap()
                .unwrap();
            runtime
                .block_on(crate::create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    Self::OWNER,
                    desc.clone(),
                    &Capability::embedded(Self::OWNER, &["schema_change"]).unwrap(),
                ))
                .unwrap()
                .unwrap();
            for (period, key) in [
                ("FY2026-P03", b"open-p03".as_slice()),
                ("FY2026-P04", b"open-p04".as_slice()),
            ] {
                runtime
                    .block_on(crate::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        period,
                        PeriodTransition::Open,
                        Self::OWNER,
                        1,
                        key,
                        desc.clone(),
                        &Capability::embedded(Self::OWNER, &["close", "post"]).unwrap(),
                        &[],
                    ))
                    .unwrap()
                    .unwrap();
            }
            let doc = crate::Document {
                book_id: book.book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: Self::OWNER,
                bytes: b"Reviewed source invoice #401".to_vec(),
            };
            let added = runtime
                .block_on(crate::add_document(&mut db, &ctx, &book, &doc))
                .unwrap()
                .unwrap();
            Self {
                runtime,
                root,
                db,
                book,
                usd,
                evidence: fa_model::entry::EvidenceRef {
                    document_oid: added.oid,
                    doc_commit: added.doc_commit,
                    role: 1,
                },
            }
        }

        fn ctx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        fn intent(
            &self,
            principal: VId,
            debit_code: &str,
            credit_code: &str,
            day: DateDay,
            cents: i128,
            key: &[u8],
        ) -> PostIntent {
            use fa_model::{LegPayload, Oid, account_vid};
            use fa_money::{Amount, Side};

            let legs = vec![
                LegPayload::simple(
                    Side::Debit,
                    account_vid(self.book.book_id, debit_code),
                    Amount::new(self.usd, cents),
                ),
                LegPayload::simple(
                    Side::Credit,
                    account_vid(self.book.book_id, credit_code),
                    Amount::new(self.usd, cents),
                ),
            ];
            let proposal = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: Erasable::seal(
                    &"scoped draft proposal".to_string(),
                    None,
                    &self.book.seal_key,
                    [31; 32],
                    [32; 24],
                ),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([33; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: vec![self.evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            PostIntent::new(proposal, Vec::new()).unwrap()
        }
    }

    fn scoped_req(
        book: &BookContext,
        capability: Capability,
        day: DateDay,
        label: &str,
    ) -> DraftRequest {
        DraftRequest {
            capability,
            effective_date: day,
            description: Erasable::seal(
                &label.to_string(),
                None,
                &book.seal_key,
                [21; 32],
                [22; 24],
            ),
        }
    }

    #[test]
    fn missing_draft_recovery_uses_only_available_operations() {
        let book_id = Id128([7; 16]);
        let name = "april-sales";
        let branch = fa_model::draft_branch(book_id, name);
        let reader = Capability::embedded(ScopedDraftFixture::AGENT, &["read"])
            .unwrap()
            .on_branch(branch)
            .unwrap();
        let poster = Capability::embedded(ScopedDraftFixture::AGENT, &["post"])
            .unwrap()
            .on_branch(branch)
            .unwrap();
        assert_eq!(
            unknown_draft_refusal(book_id, name, Some(&reader)).fix,
            "ask a principal authorized for this draft to open it"
        );
        assert_eq!(
            unknown_draft_refusal(book_id, name, Some(&poster)).fix,
            "open this draft with `fa draft new april-sales`"
        );
        let unbound = unknown_draft_refusal(book_id, name, None);
        assert!(unbound.fix.contains("`fa draft list --json`"));
        assert!(unbound.fix.contains("`fa draft new april-sales`"));
    }

    #[test]
    fn scoped_agent_capability_admits_in_scope_draft_open_plan_and_discard() {
        let mut f = ScopedDraftFixture::new();
        let name = "q1-sales";
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let agent = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Read, Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.book.book_id, name))
        .unwrap()
        .for_accounts(&["1000", "4000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap());

        let ctx = f.ctx();
        let open_req = scoped_req(&f.book, agent.clone(), day, "open scoped draft");
        let opened = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, open_req))
            .unwrap()
            .unwrap();
        assert!(!opened.already_recorded);

        let intent = f.intent(
            ScopedDraftFixture::AGENT,
            "1000",
            "4000",
            day,
            25_000,
            b"scoped-sale-1",
        );
        let plan_req = scoped_req(&f.book, agent.clone(), day, "plan scoped sale");
        let planned = f
            .runtime
            .block_on(plan_into_draft(
                &mut f.db, &ctx, &f.book, name, intent, plan_req,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(planned.plan.as_ref().unwrap().members().len(), 1);
        let member_vid = entry_vid(
            f.book.book_id,
            &ScopedDraftFixture::AGENT.0.to_le_bytes(),
            b"scoped-sale-1",
        );
        assert!(
            f.db.vertex(member_vid).unwrap().is_none(),
            "draft planning must never publish to trunk"
        );

        let shown = read_draft_admitted(&f.db, &ctx.query(), &f.book, &agent, name)
            .unwrap()
            .unwrap()
            .expect("confined draft view");
        assert_eq!(shown.state, DraftState::Open);
        assert_eq!(shown.intents.len(), 1);
        let listed = list_drafts_admitted(&f.db, &ctx.query(), &f.book, &agent)
            .unwrap()
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].body.name, name);

        let discard_req = scoped_req(&f.book, agent.clone(), day, "discard scoped draft");
        let discarded = f
            .runtime
            .block_on(discard_draft(&mut f.db, &ctx, &f.book, name, discard_req))
            .unwrap()
            .unwrap();
        assert!(!discarded.already_recorded);
        let after = read_draft_admitted(&f.db, &ctx.query(), &f.book, &agent, name)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(after.state, DraftState::Discarded);

        let frontier = f.db.frontier().unwrap();
        let unconfined = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Read, Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap();
        let post_only = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap();
        for (capability, replacement) in [
            (agent, None),
            (post_only, None),
            (unconfined, Some("q1-sales-2")),
        ] {
            let needs_new_capability = capability.branch().is_some();
            let intent = f.intent(
                capability.holder(),
                "1000",
                "4000",
                day,
                500,
                b"scoped-sale-after-discard",
            );
            let request = scoped_req(&f.book, capability, day, "plan after discard");
            let refusal = f
                .runtime
                .block_on(plan_into_draft(
                    &mut f.db, &ctx, &f.book, name, intent, request,
                ))
                .unwrap()
                .unwrap_err();
            assert_eq!(refusal.code, code::DRAFT_NOT_OPEN);
            let field_change = refusal
                .detail
                .as_ref()
                .and_then(|detail| detail.field_change.as_ref());
            if let Some(replacement) = replacement {
                let field_change = field_change.expect("unconfined callers receive a new name");
                assert_eq!(field_change.field, "draft");
                assert_eq!(field_change.one_of, [replacement]);
            } else {
                assert!(field_change.is_none());
                let expected_fix = if needs_new_capability {
                    "obtain a capability for a new draft"
                } else {
                    "open a new draft"
                };
                assert!(refusal.fix.contains(expected_fix));
            }
            assert_eq!(f.db.frontier().unwrap(), frontier);
        }
    }

    #[test]
    fn scoped_agent_capability_refuses_out_of_scope_account_or_period_in_draft() {
        let mut f = ScopedDraftFixture::new();
        let name = "q1-sales";
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let agent = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Read, Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.book.book_id, name))
        .unwrap()
        .for_accounts(&["1000", "4000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 3, 20).unwrap());

        let ctx = f.ctx();
        let open_req = scoped_req(&f.book, agent.clone(), day, "open");
        let opened = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, open_req))
            .unwrap()
            .unwrap();

        // Corrupt the DraftSet payload so any post-observation check would fail
        // with KernelError::Corrupt instead of pre-observation FA-INV-10 refusal.
        let mut poison = WriteBatch::new(relation::IN_CASE);
        poison.set_vertex_property(
            opened.draft,
            property::FA_PAYLOAD,
            Some(crate::rows::scalar_bytes("poison", vec![0xde, 0xad]).unwrap()),
        );
        f.runtime
            .block_on(f.db.write(&ctx.commit(), poison))
            .unwrap();
        assert!(
            read_draft(&f.db, &ctx.query(), &f.book, name).is_err(),
            "trap must trip if DraftSet is observed"
        );

        let head = f.db.frontier().unwrap();
        for (bad_intent, expected_axis) in [
            (
                f.intent(
                    ScopedDraftFixture::AGENT,
                    "5000",
                    "1000",
                    day,
                    1_000,
                    b"bad-acct",
                ),
                "accounts",
            ),
            (
                f.intent(
                    ScopedDraftFixture::AGENT,
                    "1000",
                    "4000",
                    DateDay::from_ymd(2026, 4, 5).unwrap(),
                    1_000,
                    b"bad-period",
                ),
                "periods",
            ),
            (
                f.intent(
                    ScopedDraftFixture::AGENT,
                    "1000",
                    "4000",
                    DateDay::from_ymd(2026, 3, 25).unwrap(),
                    1_000,
                    b"bad-effective",
                ),
                "effective",
            ),
        ] {
            let plan_req = scoped_req(&f.book, agent.clone(), day, "refused before observation");
            let refused = f
                .runtime
                .block_on(plan_into_draft(
                    &mut f.db, &ctx, &f.book, name, bad_intent, plan_req,
                ))
                .expect("must refuse cleanly before reading poisoned DraftSet")
                .unwrap_err();
            assert_eq!(refused.code, code::CAPABILITY, "{expected_axis}: {refused}");
            assert!(
                refused.message.contains(expected_axis),
                "expected `{expected_axis}` in refusal: {refused}"
            );
            assert_eq!(f.db.frontier().unwrap(), head);
        }

        let wrong_req = scoped_req(&f.book, agent, day, "wrong branch");
        let wrong_branch = f
            .runtime
            .block_on(open_draft(
                &mut f.db,
                &ctx,
                &f.book,
                "other-draft",
                wrong_req,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(wrong_branch.code, code::CAPABILITY);
        assert!(wrong_branch.message.contains("branch"), "{wrong_branch}");
        assert_eq!(f.db.frontier().unwrap(), head);
    }

    fn confined_draft_read_checks_ownership_before_history(corrupt_state: bool) {
        let mut f = ScopedDraftFixture::new();
        let name = "private-draft";
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let branch = fa_model::draft_branch(f.book.book_id, name);
        let owner = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Read, Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(branch)
        .unwrap()
        .for_accounts(&["1000", "4000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(day);
        let other = Capability::new(
            VId(73),
            fa_policy::Profile::Agent,
            &[Op::Read],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(branch)
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(day);
        let approver = Capability::new(
            ScopedDraftFixture::APPROVER,
            fa_policy::Profile::Human,
            &[Op::Read, Op::Approve],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(branch)
        .unwrap();
        let unconfined = Capability::embedded(ScopedDraftFixture::APPROVER, &["read"]).unwrap();
        let class_only = unconfined
            .clone()
            .for_classes(&[EntryClass::ORIGINAL])
            .unwrap();
        let ctx = f.ctx();

        // Admission of one exact branch does not manufacture a draft. Keep
        // the existing absent/show and empty/list results for every reader.
        for reader in [&owner, &other, &approver] {
            assert!(
                read_draft_admitted(&f.db, &ctx.query(), &f.book, reader, name)
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            assert!(
                list_drafts_admitted(&f.db, &ctx.query(), &f.book, reader)
                    .unwrap()
                    .unwrap()
                    .is_empty()
            );
        }
        let request = scoped_req(&f.book, owner.clone(), day, "private proposal");
        let opened = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, request.clone()))
            .unwrap()
            .unwrap();
        let intent = f.intent(
            ScopedDraftFixture::AGENT,
            "1000",
            "4000",
            day,
            25_000,
            b"private-sale",
        );
        let planned = f
            .runtime
            .block_on(plan_into_draft(
                &mut f.db, &ctx, &f.book, name, intent, request,
            ))
            .unwrap()
            .unwrap();

        // Ownership and explicit approval authority still allow the complete
        // view. Whole-book readers retain their existing access as well.
        for reader in [&owner, &approver, &unconfined] {
            let shown = read_draft_admitted(&f.db, &ctx.query(), &f.book, reader, name)
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(shown.body.owner, ScopedDraftFixture::AGENT);
            assert_eq!(shown.intents.len(), 1);
            assert_eq!(shown.intents[0].record, planned.recorded.control_entry);
            let listed = list_drafts_admitted(&f.db, &ctx.query(), &f.book, reader)
                .unwrap()
                .unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].intents.len(), 1);
        }
        let hidden_before = read_draft_admitted(&f.db, &ctx.query(), &f.book, &other, name)
            .unwrap()
            .unwrap_err();
        assert_eq!(hidden_before.code, code::CAPABILITY);
        assert_eq!(hidden_before.exit, exit::SAFETY);
        assert!(
            !hidden_before
                .message
                .contains(&format!("{:032x}", ScopedDraftFixture::AGENT.0)),
            "a denied read must not name the other principal"
        );
        assert!(
            list_drafts_admitted(&f.db, &ctx.query(), &f.book, &other)
                .unwrap()
                .unwrap()
                .is_empty()
        );

        let mut poison = WriteBatch::new(relation::IN_CASE);
        if corrupt_state {
            poison.set_vertex_property(
                opened.draft,
                property::STATE,
                Some(CanonicalScalar::Int(-1)),
            );
        } else {
            poison.set_vertex_property(
                planned.recorded.control_entry,
                property::FA_PAYLOAD,
                Some(crate::rows::scalar_bytes("poison", vec![0xde, 0xad]).unwrap()),
            );
        }
        f.runtime
            .block_on(f.db.write(&ctx.commit(), poison))
            .unwrap();
        let head = f.db.frontier().unwrap();

        // Naming a draft must not reveal its existence or decode its members
        // to a class-limited reader without a branch, even when the caller
        // guesses the actual class of the retained proposal.
        for candidate in [name, "absent-draft"] {
            let refusal = read_draft_admitted(&f.db, &ctx.query(), &f.book, &class_only, candidate)
                .expect("class admission precedes every draft lookup")
                .unwrap_err();
            assert_eq!(refusal.code, code::CAPABILITY);
            assert!(refusal.message.contains("classes"));
        }
        let refusal = list_drafts_admitted(&f.db, &ctx.query(), &f.book, &class_only)
            .expect("class admission precedes the draft scan")
            .unwrap_err();
        assert_eq!(refusal.code, code::CAPABILITY);
        assert!(refusal.message.contains("classes"));

        let hidden_after = read_draft_admitted(&f.db, &ctx.query(), &f.book, &other, name)
            .expect("unowned draft history must not be decoded")
            .unwrap_err();
        assert_eq!(hidden_after.code, hidden_before.code);
        assert_eq!(hidden_after.exit, hidden_before.exit);
        assert_eq!(hidden_after.message, hidden_before.message);
        assert!(
            list_drafts_admitted(&f.db, &ctx.query(), &f.book, &other)
                .expect("hidden draft history must not be decoded while listing")
                .unwrap()
                .is_empty()
        );
        // The trap is real: admitted readers still diagnose corruption, so
        // hiding private histories never turns corrupt accounting data green.
        for reader in [&owner, &approver, &unconfined] {
            assert!(read_draft_admitted(&f.db, &ctx.query(), &f.book, reader, name).is_err());
            assert!(list_drafts_admitted(&f.db, &ctx.query(), &f.book, reader).is_err());
        }
        let outsider = Capability::embedded(VId(73), &["post"]).unwrap();
        let request = scoped_req(&f.book, outsider.clone(), day, "request on private draft");
        let owner_id = format!("{:032x}", owner.holder().0);
        let conflict = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, request.clone()))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict.code, code::IDEMPOTENCY_CONFLICT);
        assert!(!conflict.message.contains(&owner_id));
        let intent = f.intent(outsider.holder(), "1000", "4000", day, 100, b"other-sale");
        let denied = f
            .runtime
            .block_on(plan_into_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                intent,
                request.clone(),
            ))
            .expect("a non-owner cannot observe the retained members while planning")
            .unwrap_err();
        assert_eq!(denied.code, code::CAPABILITY);
        assert!(!denied.message.contains(&owner_id));
        let denied = f
            .runtime
            .block_on(discard_draft(&mut f.db, &ctx, &f.book, name, request))
            .expect("discard authority is checked before reading member history")
            .unwrap_err();
        assert_eq!(denied.code, code::CAPABILITY);
        assert!(denied.message.contains("approve"));

        let self_promotion = scoped_req(
            &f.book,
            Capability::embedded(owner.holder(), &["approve"]).unwrap(),
            day,
            "self-promotion",
        );
        let denied = f
            .runtime
            .block_on(promote_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                self_promotion,
            ))
            .expect("self-promotion is refused before decoding the draft")
            .unwrap_err();
        assert_eq!(denied.code, fa_policy::denial::code::SOD);
        assert_eq!(f.db.frontier().unwrap(), head);
    }

    #[test]
    fn confined_draft_reads_authorize_before_decoding_member_history() {
        confined_draft_read_checks_ownership_before_history(false);
    }

    #[test]
    fn confined_draft_reads_authorize_before_decoding_container_state() {
        confined_draft_read_checks_ownership_before_history(true);
    }

    #[test]
    fn confined_draft_operations_check_the_owner_before_reading_history() {
        let mut f = ScopedDraftFixture::new();
        let name = "owner-boundary";
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let branch = fa_model::draft_branch(f.book.book_id, name);
        let owner = Capability::embedded(ScopedDraftFixture::OWNER, &["read", "post"]).unwrap();
        let agent = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Read, Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(branch)
        .unwrap()
        .for_accounts(&["1000", "4000"])
        .unwrap();
        let reviewer = Capability::new(
            ScopedDraftFixture::APPROVER,
            fa_policy::Profile::Human,
            &[Op::Read, Op::Approve],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(branch)
        .unwrap();
        let ctx = f.ctx();
        let open = scoped_req(&f.book, owner.clone(), day, "open owned draft");
        let opened = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, open))
            .unwrap()
            .unwrap();
        let admitted = read_draft_admitted(&f.db, &ctx.query(), &f.book, &reviewer, name)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(admitted.vid, opened.draft);

        let head = f.db.frontier().unwrap();
        let collision = scoped_req(&f.book, agent.clone(), day, "open an existing name");
        let refusal = f
            .runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, collision))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(refusal.message, format!("draft `{name}` already exists"));
        assert!(refusal.fix.contains("obtain a capability for a new draft"));
        assert_eq!(f.db.frontier().unwrap(), head);

        // The header keeps its authenticated owner. The Open record fails
        // decoding if a caller reaches the journal history of this draft.
        let mut damage = WriteBatch::new(relation::IN_CASE);
        damage.set_vertex_property(
            opened.control_entry,
            property::FA_PAYLOAD,
            Some(crate::rows::scalar_bytes("draft test", vec![0xde, 0xad]).unwrap()),
        );
        f.runtime
            .block_on(f.db.write(&ctx.commit(), damage))
            .unwrap();
        let head = f.db.frontier().unwrap();
        assert!(read_draft_admitted(&f.db, &ctx.query(), &f.book, &owner, name).is_err());
        let refused = read_draft_admitted(&f.db, &ctx.query(), &f.book, &agent, name)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::CAPABILITY);
        assert!(
            list_drafts_admitted(&f.db, &ctx.query(), &f.book, &agent)
                .unwrap()
                .unwrap()
                .is_empty()
        );

        let intent = f.intent(agent.holder(), "1000", "4000", day, 1_000, b"other-owner");
        let plan = scoped_req(&f.book, agent.clone(), day, "plan other draft");
        let refused = f
            .runtime
            .block_on(plan_into_draft(
                &mut f.db, &ctx, &f.book, name, intent, plan,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::CAPABILITY);
        let discard = scoped_req(&f.book, agent, day, "discard other draft");
        let refused = f
            .runtime
            .block_on(discard_draft(&mut f.db, &ctx, &f.book, name, discard))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::CAPABILITY);
        assert_eq!(f.db.frontier().unwrap(), head);
    }

    #[test]
    fn promote_draft_requires_trunk_reach_covering_all_draft_proposals() {
        let mut f = ScopedDraftFixture::new();
        let name = "union-check";
        let march = DateDay::from_ymd(2026, 3, 15).unwrap();
        let april = DateDay::from_ymd(2026, 4, 10).unwrap();
        let agent = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.book.book_id, name))
        .unwrap()
        .for_accounts(&["1000", "4000", "5000"])
        .unwrap()
        .for_periods(&["FY2026-P03", "FY2026-P04"])
        .unwrap();

        let ctx = f.ctx();
        let open_req = scoped_req(&f.book, agent.clone(), march, "open union draft");
        f.runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, open_req))
            .unwrap()
            .unwrap();
        let p1 = f.intent(
            ScopedDraftFixture::AGENT,
            "1000",
            "4000",
            march,
            10_000,
            b"union-m1",
        );
        let p2 = f.intent(
            ScopedDraftFixture::AGENT,
            "5000",
            "1000",
            april,
            4_000,
            b"union-m2",
        );
        for (idx, intent) in [p1, p2].into_iter().enumerate() {
            let plan_req = scoped_req(&f.book, agent.clone(), march, &format!("plan {idx}"));
            f.runtime
                .block_on(plan_into_draft(
                    &mut f.db, &ctx, &f.book, name, intent, plan_req,
                ))
                .unwrap()
                .unwrap();
        }

        let base_approver = || {
            Capability::new(
                ScopedDraftFixture::APPROVER,
                fa_policy::Profile::Human,
                &[Op::Read, Op::Approve],
                ScopedDraftFixture::OWNER,
            )
            .unwrap()
        };
        let head = f.db.frontier().unwrap();
        for (narrow_promoter, expected_axis) in [
            (
                base_approver().for_accounts(&["1000", "4000"]).unwrap(),
                "accounts",
            ),
            (
                base_approver().for_periods(&["FY2026-P03"]).unwrap(),
                "periods",
            ),
            (base_approver().effective_through(march), "effective"),
        ] {
            let promote_req = scoped_req(&f.book, narrow_promoter, april, "narrow promote");
            let refused = f
                .runtime
                .block_on(promote_draft(&mut f.db, &ctx, &f.book, name, promote_req))
                .unwrap()
                .unwrap_err();
            assert_eq!(refused.code, code::CAPABILITY, "{expected_axis}: {refused}");
            assert!(
                refused.message.contains(expected_axis),
                "expected `{expected_axis}` in refusal: {refused}"
            );
            assert_eq!(f.db.frontier().unwrap(), head);
        }

        let covering_promoter = base_approver()
            .for_accounts(&["1000", "4000", "5000"])
            .unwrap()
            .for_periods(&["FY2026-P03", "FY2026-P04"])
            .unwrap()
            .effective_through(DateDay::from_ymd(2026, 4, 30).unwrap());
        let cover_req = scoped_req(&f.book, covering_promoter, april, "covering promote");
        let promoted = f
            .runtime
            .block_on(promote_draft(&mut f.db, &ctx, &f.book, name, cover_req))
            .unwrap()
            .unwrap();
        assert_eq!(promoted.entries.len(), 2);
        for entry_ref in &promoted.entries {
            assert!(f.db.vertex(entry_ref.vid).unwrap().is_some());
        }
        assert_eq!(
            read_draft(&f.db, &ctx.query(), &f.book, name)
                .unwrap()
                .unwrap()
                .state,
            DraftState::Promoted
        );
    }

    #[test]
    fn housekeeping_commits_keep_draft_review_current_while_substantive_commits_report_exact_diff()
    {
        let mut f = ScopedDraftFixture::new();
        let name = "review-housekeeping";
        let march = DateDay::from_ymd(2026, 3, 15).unwrap();
        let agent = Capability::new(
            ScopedDraftFixture::AGENT,
            fa_policy::Profile::Agent,
            &[Op::Post],
            ScopedDraftFixture::OWNER,
        )
        .unwrap()
        .on_branch(fa_model::draft_branch(f.book.book_id, name))
        .unwrap();
        let controller = Capability::new(
            ScopedDraftFixture::APPROVER,
            fa_policy::Profile::Human,
            &[Op::Read, Op::Approve],
            ScopedDraftFixture::OWNER,
        )
        .unwrap();

        let ctx = f.ctx();
        let open_req = scoped_req(&f.book, agent.clone(), march, "open");
        f.runtime
            .block_on(open_draft(&mut f.db, &ctx, &f.book, name, open_req))
            .unwrap()
            .unwrap();
        let intent1 = f.intent(
            ScopedDraftFixture::AGENT,
            "1000",
            "4000",
            march,
            25_000,
            b"hk-1",
        );
        let plan_req = scoped_req(&f.book, agent.clone(), march, "plan 1");
        f.runtime
            .block_on(plan_into_draft(
                &mut f.db, &ctx, &f.book, name, intent1, plan_req,
            ))
            .unwrap()
            .unwrap();

        let review_before = f
            .runtime
            .block_on(draft_review_digest(&mut f.db, &ctx, &f.book, name))
            .unwrap()
            .unwrap()
            .expect("non-empty draft has review digest");
        assert!(review_before.entries_only_digest.is_some());

        // 1. Commit an AccessEvent (recorded read) + a TimeTick + a derived RegisterState cache write:
        //    NONE of these may change `source_digest`!
        let mut access_batch = WriteBatch::new(relation::DERIVED_FROM);
        access_batch.create_vertex(
            VId(88_001),
            vec![label::ACCESS_EVENT],
            vec![(
                property::BOOK_ID,
                scalar_bytes("book", f.book.book_id.0.to_vec()).unwrap(),
            )],
        );
        f.runtime
            .block_on(f.db.write(&ctx.commit(), access_batch))
            .unwrap();

        let tick_cap = Capability::embedded(ScopedDraftFixture::OWNER, &["witness"]).unwrap();
        let tick_ns = u64::try_from(march.0).unwrap() * 86_400_000_000_000 + 3_600_000_000_000;
        let tick_req = crate::sweep::TickRequest {
            observed_utc_ns: tick_ns,
            source: crate::sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok: true,
            principal_ref: ScopedDraftFixture::OWNER,
            capability: tick_cap,
            idempotency_key: b"hk-tick-1".to_vec(),
            description: Erasable::seal(
                &"tick".to_string(),
                None,
                &f.book.seal_key,
                [0x41; 32],
                [0x42; 24],
            ),
        };
        f.runtime
            .block_on(crate::sweep::record_tick(
                &mut f.db, &ctx, &f.book, tick_req,
            ))
            .unwrap()
            .unwrap();

        let mut cache_batch = WriteBatch::new(relation::IN_PERIOD);
        cache_batch.ensure_vertex(VId(88_002), vec![label::REGISTER_STATE], Vec::new());
        cache_batch.set_vertex_label(VId(88_002), label::REGISTER_STATE, true);
        cache_batch.set_vertex_property(
            VId(88_002),
            property::BOOK_ID,
            Some(scalar_bytes("book", f.book.book_id.0.to_vec()).unwrap()),
        );
        f.runtime
            .block_on(f.db.write(&ctx.commit(), cache_batch))
            .unwrap();

        let review_after_hk = f
            .runtime
            .block_on(draft_review_digest(&mut f.db, &ctx, &f.book, name))
            .unwrap()
            .unwrap()
            .expect("review after housekeeping");
        assert_eq!(
            review_after_hk.source_digest, review_before.source_digest,
            "AccessEvent, TimeTick, and derived RegisterState writes must not stale a review"
        );
        assert_eq!(
            review_after_hk.effective_known_at,
            review_before.effective_known_at
        );

        // 2. Commit a substantive unrelated draft elsewhere in the book:
        //    NOW `review_before.source_digest` MUST be refused with FA-REF-034 naming DraftControl!
        let other_open = scoped_req(
            &f.book,
            Capability::embedded(ScopedDraftFixture::OWNER, &["post"]).unwrap(),
            march,
            "other draft",
        );
        f.runtime
            .block_on(open_draft(
                &mut f.db,
                &ctx,
                &f.book,
                "unrelated-other",
                other_open,
            ))
            .unwrap()
            .unwrap();

        let stale_req = scoped_req(&f.book, controller.clone(), march, "stale promote");
        let stale_err = f
            .runtime
            .block_on(promote_reviewed_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                stale_req,
                review_before.source_digest,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(stale_err.code, code::PLAN_INVALIDATED);
        assert!(
            stale_err.message.contains("DraftControl"),
            "stale refusal must list what committed since: {}",
            stale_err.message
        );

        // 3. A foreign digest must say it matches no reviewed state of this draft.
        let foreign_req = scoped_req(&f.book, controller.clone(), march, "foreign promote");
        let foreign_err = f
            .runtime
            .block_on(promote_reviewed_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                foreign_req,
                [0xEF; 32],
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(foreign_err.code, code::PLAN_INVALIDATED);
        assert!(
            foreign_err.message.contains("another draft")
                || foreign_err
                    .message
                    .contains("does not match any reviewed state"),
            "foreign digest refusal should say so: {}",
            foreign_err.message
        );

        // 4. Adding a second plan to the draft makes the old digest say the draft changed.
        let before_plan2 = f
            .runtime
            .block_on(draft_review_digest(&mut f.db, &ctx, &f.book, name))
            .unwrap()
            .unwrap()
            .expect("review before plan 2");
        let intent2 = f.intent(
            ScopedDraftFixture::AGENT,
            "5000",
            "1000",
            march,
            5_000,
            b"hk-2",
        );
        let plan2_req = scoped_req(&f.book, agent, march, "plan 2");
        f.runtime
            .block_on(plan_into_draft(
                &mut f.db, &ctx, &f.book, name, intent2, plan2_req,
            ))
            .unwrap()
            .unwrap();
        let changed_req = scoped_req(&f.book, controller.clone(), march, "changed promote");
        let changed_err = f
            .runtime
            .block_on(promote_reviewed_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                changed_req,
                before_plan2.source_digest,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(changed_err.code, code::PLAN_INVALIDATED);
        assert!(
            changed_err
                .message
                .contains("has changed since that review"),
            "changed draft refusal should say draft changed: {}",
            changed_err.message
        );

        // 5. A narrow-scope approver covering the draft's accounts/periods can
        //    promote with `entries_only_digest`, and an exact retry still works
        //    after another AccessEvent read!
        let current = f
            .runtime
            .block_on(draft_review_digest(&mut f.db, &ctx, &f.book, name))
            .unwrap()
            .unwrap()
            .expect("current review");
        let scoped_controller = controller
            .for_accounts(&["1000", "4000", "5000"])
            .unwrap()
            .for_periods(&["FY2026-P03"])
            .unwrap();
        let entries_digest = current.entries_only_digest.expect("entries_only_digest");
        let ok_req = scoped_req(&f.book, scoped_controller.clone(), march, "scoped promote");
        let promoted = f
            .runtime
            .block_on(promote_reviewed_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                ok_req,
                entries_digest,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(promoted.entries.len(), 2);
        assert!(!promoted.already_recorded);

        // Retry with the whole-book digest succeeds even after a post-promotion read!
        let retry_req = scoped_req(
            &f.book,
            Capability::new(
                ScopedDraftFixture::APPROVER,
                fa_policy::Profile::Human,
                &[Op::Read, Op::Approve],
                ScopedDraftFixture::OWNER,
            )
            .unwrap(),
            march,
            "retry promote",
        );
        let retried = f
            .runtime
            .block_on(promote_reviewed_draft(
                &mut f.db,
                &ctx,
                &f.book,
                name,
                retry_req,
                current.source_digest,
            ))
            .unwrap()
            .unwrap();
        assert!(retried.already_recorded);
        assert_eq!(retried.recorded_at, promoted.recorded_at);
    }
}
