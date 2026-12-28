//! Identity conflict resolution, mirror-checked entry decoding, footprint scope
//! admission, request authorization, and coordinate validation for [`super::post`].

use std::collections::{BTreeMap, BTreeSet};

use fa_model::symbols::{label, property};
use fa_model::{Disposition, Entry, EntryClass, EntryPayload, EntryRef, Id128, SealKey};
use fgdb::{Database, VertexRow, WriteTxn};
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use super::{Capability, PostRequest, Posted, SettlementWork};
use crate::genesis::BookContext;
use crate::limit;
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{leg_vid, prop, reversal_vid};

/// What a committed batch reports for one member (plan §5.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchMember {
    pub entry_ref: EntryRef,
    pub period: String,
}

/// How an entry's identity was derived (plan §4.9, §5.4): from the
/// principal's idempotency key, or from the target it corrects or resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Identity {
    Key,
    Reversal,
    Replacement,
    Resolution,
}

/// The existing row at this identity (plan §4.9, FA-INV-09), decided in
/// this order: (1) exact prepared bytes — the stored `proposal_digest` equals
/// the new one — is the recorded outcome without opening anything, so a
/// byte-identical replay works even after erasure; (2) a target-derived
/// identity (reversal, replacement, resolution) claimed by a different principal is a
/// conflict, never a comparison (such an identity is not principal-scoped, so
/// comparing would let one principal probe another's sealed content); (3)
/// otherwise a private plaintext transcript under the book key decides equal
/// (recorded) or different (conflict); (4) a field that cannot be opened is
/// "cannot verify", never a claimed equivalence.
pub(crate) fn recorded_or_conflict(
    row: &VertexRow,
    stored: &Entry,
    proposal: &EntryPayload,
    key: &SealKey,
    identity: Identity,
) -> Result<Result<Posted, Refusal>, KernelError> {
    let entry_ref = EntryRef {
        vid: row.vid,
        entry_digest: stored.entry_digest,
    };
    let recorded = Posted::AlreadyRecorded {
        entry_ref,
        recorded_at: row.created_at,
    };
    // A balancing post's identity binds its request (plan §5.5): a stored
    // balancing entry is compared in request form — its legs at the
    // requested amount, never at what moved.
    let request_form = limit::request_form(&stored.proposal)?;
    let stored_digest = match &request_form {
        Some(r) => r.proposal_digest()?,
        None => stored.proposal_digest,
    };
    if stored_digest == proposal.proposal_digest()? {
        return Ok(Ok(recorded));
    }
    let mut conflict = identity_conflict(identity, row.vid);
    if identity == Identity::Key
        && let Some(key) = fresh_key(proposal)?
    {
        conflict = conflict.or_field_change("idempotency_key", vec![key]);
    }
    if identity != Identity::Key && stored.proposal.principal_ref != proposal.principal_ref {
        return Ok(Err(conflict));
    }
    match (
        request_form
            .as_ref()
            .unwrap_or(&stored.proposal)
            .semantic_digest(key),
        proposal.semantic_digest(key),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(Ok(recorded)),
        (Ok(_), Ok(_)) => Ok(Err(conflict)),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                format!(
                    "an entry with this identity exists ({:032x}) but a sealed field cannot be opened, so equivalence cannot be verified",
                    row.vid.0
                ),
                "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                "resubmit the exact prepared bytes to get the recorded outcome, read it with `fa entry show`, or use a new idempotency key for new content",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}

/// The conflict for an identity already taken by different content.
pub(super) fn identity_conflict(identity: Identity, vid: VId) -> Refusal {
    match identity {
        Identity::Reversal => Refusal::new(
            code::ALREADY_REVERSED,
            exit::CONFLICT,
            format!("the target is already reversed by entry {:032x}", vid.0),
            "plan §4.9 (one reversal per target, by identity)",
            format!(
                "cite the existing reversal instead of posting another (`fa entry show {:032x}`)",
                vid.0
            ),
        )
        .at("entry", format!("{:032x}", vid.0)),
        Identity::Resolution => Refusal::new(
            code::ALREADY_RESOLVED,
            exit::CONFLICT,
            format!(
                "the pending entry is already resolved by entry {:032x}",
                vid.0
            ),
            "plan §5.4 (one resolution per pending entry, by identity)",
            format!(
                "read the existing resolution with `fa entry show {:032x}`; a pending entry is resolved exactly once",
                vid.0
            ),
        )
        .at("entry", format!("{:032x}", vid.0)),
        Identity::Replacement => Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "the target's atomic replacement identity {:032x} is already bound to a different pair",
                vid.0
            ),
            "plan §8.2 (one replacement per target, paired at one CommitSeq)",
            "resubmit the identical reversal and replacement to retrieve both recorded outcomes, or correct the current replacement with a new pair",
        ),
        Identity::Key => Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "idempotency key reused with different content; the recorded entry is {:032x}",
                vid.0
            ),
            "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
            format!(
                "resubmit the identical intent to get the recorded outcome (`fa entry show {:032x}` shows it), or use a new idempotency key for new content",
                vid.0
            ),
        )
        .at("entry", format!("{:032x}", vid.0)),
    }
}

/// A fresh idempotency key for content that conflicts with a recorded key:
/// the key and 8 hex digits of the new proposal's digest, so retrying the
/// same new content with it is itself idempotent. `None` when the key is not
/// printable text.
fn fresh_key(proposal: &EntryPayload) -> Result<Option<String>, KernelError> {
    let Ok(key) = core::str::from_utf8(&proposal.idempotency_key) else {
        return Ok(None);
    };
    if key.is_empty() || key.chars().any(char::is_control) {
        return Ok(None);
    }
    let digest = proposal.proposal_digest()?;
    let hex: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    Ok(Some(format!("{key}-{hex}")))
}

/// A reversal's target is absent — or, to a scoped token, not wholly in its
/// scope: one envelope, so the token cannot tell the two apart.
pub(super) fn no_reversal_target(vid: VId) -> Refusal {
    Refusal::new(
        code::REVERSAL_TARGET,
        exit::REFUSAL,
        format!("no entry {:032x} in this book", vid.0),
        "plan §4.4",
        "fa entry show <vid> to find the entry to reverse",
    )
}

/// A resolution's hold is absent, or not wholly in a scoped token's scope.
pub(super) fn no_resolution_target(vid: VId) -> Refusal {
    Refusal::new(
        code::RESOLUTION_TARGET,
        exit::REFUSAL,
        format!("no entry {:032x} in this book", vid.0),
        "plan §5.4",
        "fa entry show <vid> to find the pending entry to resolve",
    )
}

/// Leg `i`'s settlement target is absent, or not wholly in a scoped token's
/// scope.
pub(super) fn no_settle_target(i: usize, vid: VId) -> Refusal {
    Refusal::new(
        code::SETTLE_TARGET,
        exit::REFUSAL,
        format!("leg {i}: no entry {:032x} in this book", vid.0),
        "plan §5.7",
        "fa open-items --account <code> lists the open items to apply to",
    )
}

/// Whether a scoped token reaches the entry at `vid`: decided from its
/// metadata alone ([`policy::entry_in_scope_by_metadata`]), so an entry
/// outside the scope is never loaded or decoded. `false` for an absent
/// vertex or a non-entry too: one answer for all three.
pub(super) fn reaches<V: asupersync::fs::Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    req: &PostRequest,
    scope: Option<&fa_policy::AccountScope>,
    vid: VId,
) -> Result<bool, KernelError> {
    policy::entry_in_scope_by_metadata(txn, db, book, &req.capability, scope, vid)
}

/// Current lineage parity with a point witness on every possible successor.
pub(super) fn entry_is_reversed<V: asupersync::fs::Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    vid: VId,
) -> Result<bool, KernelError> {
    let mut reversed = false;
    let mut current = vid;
    let mut seen = BTreeSet::new();
    while txn
        .vertex_has_label(db, reversal_vid(current), label::ENTRY)?
        .is_some()
    {
        if !seen.insert(current) {
            return Err(KernelError::Corrupt(format!(
                "reversal lineage of {:032x} cycles",
                vid.0
            )));
        }
        reversed = !reversed;
        current = reversal_vid(current);
    }
    Ok(reversed)
}

/// Admit a named reversal source's complete ancestry and applied-to footprint
/// from metadata before decoding each reached entry. Callers must separately
/// admit current source authority; this returns no payload or broader grant.
/// Absent, non-entry and out-of-scope sources have the same false result.
pub(crate) fn reversal_source_in_scope<V: asupersync::fs::Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    scope: Option<&fa_policy::AccountScope>,
    target: VId,
) -> Result<bool, KernelError> {
    let mut admitted = BTreeMap::new();
    let mut reached = |vid: VId| -> Result<bool, KernelError> {
        if let Some(result) = admitted.get(&vid) {
            return Ok(*result);
        }
        let result = policy::entry_in_scope_by_metadata(txn, db, book, capability, scope, vid)?;
        admitted.insert(vid, result);
        Ok(result)
    };
    let mut current = target;
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(current) {
            return Err(KernelError::Corrupt(format!(
                "reversal ancestry of {:032x} cycles",
                target.0
            )));
        }
        if !reached(current)? {
            return Ok(false);
        }
        let row = txn
            .vertex(db, current)?
            .ok_or_else(|| KernelError::Corrupt("an admitted reversal target vanished".into()))?;
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        let predecessors = entry.proposal.supersession.iter().map(|s| s.target.vid);
        let applied = entry
            .proposal
            .legs
            .iter()
            .flat_map(|leg| leg.settles.iter().map(|s| s.target.vid));
        for vid in predecessors.chain(applied) {
            if !reached(vid)? {
                return Ok(false);
            }
        }
        if entry.proposal.class == EntryClass::REVERSAL
            && let [first] = entry.proposal.supersession.as_slice()
        {
            current = first.target.vid;
        } else {
            return Ok(true);
        }
    }
}

/// Step 3''' for a scoped token (plan §14.2, CobaltGull 3570): the targets
/// the commit releases, applies to or undoes are part of its footprint — a
/// resolution's hold (every leg, so a partial Posts never silently releases
/// an out-of-scope leg), each settled entry, and a reversal's target with
/// its predecessor and every entry its legs applied to (the undo, WhiteCreek
/// 3584). Each is judged from metadata before any payload of it is read;
/// only the reversal's target, once admitted, is decoded here (its payload
/// names the rest), and a payload that disagrees with its admitted mirrors
/// is corruption. Out of scope, absent or not an entry, the refusal is the
/// path's own "no entry" envelope.
pub(super) fn footprint_refusal<V: asupersync::fs::Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    req: &PostRequest,
    scope: Option<&fa_policy::AccountScope>,
    reversal_target: Option<EntryRef>,
    resolution: Option<&(EntryRef, Disposition)>,
) -> Result<Option<Refusal>, KernelError> {
    // Scope checks enumerate an entry's complete leg metadata. Repeating
    // them for each applying leg makes one large settled entry quadratic.
    // This preparation has one immutable staged basis until all laws pass;
    // the first successful read keeps every required transaction witness.
    let mut admitted = BTreeMap::new();
    let mut reached = |vid: VId| -> Result<bool, KernelError> {
        if let Some(result) = admitted.get(&vid) {
            return Ok(*result);
        }
        let result = reaches(txn, db, book, req, scope, vid)?;
        admitted.insert(vid, result);
        Ok(result)
    };
    if let Some(target) = reversal_target
        && !reversal_source_in_scope(txn, db, book, &req.capability, scope, target.vid)?
    {
        return Ok(Some(no_reversal_target(target.vid)));
    }
    if let Some((target, _)) = resolution
        && !reached(target.vid)?
    {
        return Ok(Some(no_resolution_target(target.vid)));
    }
    for (i, leg) in req.proposal.legs.iter().enumerate() {
        for s in &leg.settles {
            if !reached(s.target.vid)? {
                return Ok(Some(no_settle_target(i, s.target.vid)));
            }
        }
    }
    Ok(None)
}

pub(super) fn not_implemented(class_name: &str) -> Refusal {
    let (message, cite, fix) = match class_name {
        // Only an entry whose legs failed the legal-entity check reaches
        // these (post.rs, `leg_entities`): base values are refused there
        // because of the legs, not for want of the FX law, which is live.
        "leg.dimension_set" | "leg.base_amount" | "base_totals" => (
            format!(
                "`{class_name}`: a leg names a dimension that is not registered, or a legal entity this book does not admit"
            ),
            "plan §4.1 (LegalEntity), §4.3 (dimensions)",
            "name on each leg only a legal entity of the book (fa entity list), a party, and values of registered dimension kinds (fa dimension list)".to_string(),
        ),
        // A consolidation run computes its eliminations and certifies them;
        // plan §12.3's promotion of them to trunk is not built (fa-76hy).
        "Elimination" => (
            "`Elimination` is registered, but this build posts no Elimination entry".to_string(),
            "plan §12.3 (a consolidation run generates the eliminations; promoting them to trunk is not built, fa-76hy)",
            "post nothing: fa consolidate --period <code> computes a group's eliminations in each run".to_string(),
        ),
        // Applications ride an entry that posts them (post.rs step 1e);
        // a Reversal, a hold and a Migration chunk have refusals of their own.
        "settles on this entry class" => (
            "`settles` on this entry class: applications post on an Original, an Adjusting or a Replacement entry, or on a Resolution that posts its hold, and applying through the other classes is not built".to_string(),
            "plan §5.7 (applications ride the entry that posts), §8.2",
            "remove `settles` from this entry and apply the amounts on an entry that posts them: an Original or Adjusting entry (fa post --intent <file>), a corrected entry (fa replace <vid> --reason <name> --intent <corrected.json>), or a resolution that posts a hold (fa resolve --intent <res.json>)".to_string(),
        ),
        "supersession on a non-Reversal class" => (
            "a `supersession` on this entry class: only a Reversal, a Replacement, a Reclassification, a Revision or a Restatement supersedes an entry".to_string(),
            "plan §8.1, §8.2 (registries/supersession_kinds.toml: each kind names the class that carries it)",
            "remove `supersession`; correct an entry with fa reverse <vid> --reason <name>, fa replace <vid> --reason <name> --intent <corrected.json> or fa reclass <vid> --from <account> --to <account> --amount <amount> --reason <name>; a Revision or Restatement posts through its restatement case (fa case post <case>), and a resolution names its hold in `pending.resolution_of` (fa resolve --intent <res.json>)".to_string(),
        ),
        // Undoing a reversal re-applies the original's applications; that is
        // built only for foreign money applied under a settlement law.
        "re-application by reversing a reversal" => (
            "reversing this reversal would re-apply amounts the original applied with base values, and re-application is built only for foreign-currency legs applied under SettlementCarryingBasis, SettlementSpotCarrying or SettlementAllocatedCarrying".to_string(),
            "plan §5.7, §8.2 (undoing a reversal re-applies the original's applications); registries/fx_laws.toml",
            "leave the reversal standing and post the original's legs and `settles` again as a new entry (fa post --intent <file>), whose applications and base values are judged under the FX law its base_totals name".to_string(),
        ),
        _ => (
            format!("`{class_name}`: this build does not post it"),
            "plan §18.1 (a slice is a subset of the final abstraction, never a substitute)",
            "post an entry class this build posts, through its command (fa post, fa reverse, fa replace, fa reclass, fa reserve or fa resolve); fa capabilities --json lists the registered classes under entry_classes".to_string(),
        ),
    };
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        message,
        cite,
        fix,
    )
}

/// Admit the explicit request before observing any accounting object. A
/// compound operation calls this for both capabilities before preparing
/// either member; preparation repeats it and retains the current-policy
/// witnesses in the transaction that will publish the effects.
/// How the posting pipeline admits a request (plan §14.2, §15.2, §15.3).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Admission {
    /// Publish under the request's own capability ([`fa_policy::admit_base_for_post`]).
    Commit,
    /// An authenticated single or replacement plan. Only the plan verifier
    /// constructs this token; it supplies the rehearsal, never authority.
    VerifiedPlan(crate::plan::VerifiedPostPlan),
    /// A member of an authenticated atomic batch. Only the batch verifier
    /// can make this token after checking the complete artifact and caller
    /// binding. The caller still needs their own trunk authority; the token
    /// satisfies only the capability's required dry-run prerequisite.
    VerifiedBatch(crate::batch::VerifiedBatchPlan),
    /// A fixed occurrence derived by the approved recurring scheduler.
    Recurring(crate::recurring::Executing),
    /// A dry run ([`fa_policy::admit_base_for_plan`]): never published.
    Plan,
    /// The complete ordered preview of an admitted draft. Retained aggregate
    /// proposals may revalidate unchanged sources across planning records;
    /// their original bytes remain fixed and this preparation cannot publish.
    PlanDraft(crate::draft::Planning),
    /// One planned intent of a draft's promotion (plan §15.2): it publishes
    /// under its planner's own capability, every check of which still runs,
    /// while its trunk authority is the promoter's, whom [`crate::draft`]
    /// admitted and witnesses in this transaction. Only that module can
    /// make the token.
    Promote(crate::draft::Promoting),
    /// One retained draft intent in an owned, freshly replayed memory book.
    /// Only the draft rehearsal factory can make this token; no source book
    /// is published or promoted. Original planner authority and every other
    /// posting law remain in force at the exact selected source coordinate.
    ScratchDraft(crate::draft::Rehearsing),
    /// One manifest entry of an Approved restatement case's posting batch
    /// (plan §8.3). Only [`crate::case`] makes the token, inside its Post;
    /// the entry publishes under the poster's own capability with every
    /// check of [`Admission::Commit`], and only a case's entry is admitted
    /// this way (a case's entry is admitted no other way).
    Case(crate::case::Posting),
    /// One Plan record of a scenario, posted into the scenario's owned,
    /// freshly replayed memory book (plan §15.2). Only
    /// [`crate::scenario::materialize_into`] makes the token. A
    /// case-bound class is rehearsed there without its case: the period
    /// law, the planner's authority and every other posting law hold,
    /// and the case's approvals bind its entries only at the case's own
    /// Post. No source book is published.
    ScratchScenario(crate::scenario::Rehearsing),
}

impl Admission {
    pub(crate) fn effect_branch(self, proposal_branch: Id128) -> Id128 {
        match self {
            Self::PlanDraft(token) => token.branch(),
            Self::Promote(token) => token.branch(),
            Self::ScratchDraft(token) => token.branch(),
            _ => proposal_branch,
        }
    }

    /// Source derivation is part of an already authorized native draft act
    /// only when the retained capability is explicitly confined to the same
    /// private token's branch. Callers still run `authorize_request` first.
    pub(crate) fn admits_confined_draft_sources(self, capability: &Capability) -> bool {
        let branch = match self {
            Self::PlanDraft(token) => token.branch(),
            Self::Promote(token) => token.branch(),
            Self::ScratchDraft(token) => token.branch(),
            _ => return false,
        };
        capability.branch() == Some(branch)
    }
}

pub(crate) fn authorize_request<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    req: &PostRequest,
    admission: Admission,
) -> Outcome<Option<fa_policy::AccountScope>> {
    let proposal = &req.proposal;
    let recurring = match admission {
        Admission::Recurring(token) => Some(token),
        _ => None,
    };
    if let Err(refusal) = crate::recurring::admission(proposal, recurring) {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = validate_post_coordinate(book, proposal) {
        return Ok(Err(refusal));
    }
    // Human promotion and scratch rehearsal preserve every capability
    // check except the Agent trunk prohibition. The effect admission is also
    // used by the automatic reversal executor, whose attribution is System.
    let planning = matches!(
        admission,
        Admission::Plan
            | Admission::PlanDraft(_)
            | Admission::Promote(_)
            | Admission::ScratchDraft(_)
    );
    if matches!(
        admission,
        Admission::Commit | Admission::Case(_) | Admission::Recurring(_)
    ) && req.capability.has_requires_dry_run_caveat()
    {
        return Ok(Err(policy::refusal(&fa_policy::Denial::OutOfScope {
            caveat: "requires_dry_run",
            value: "a direct commit without a verified plan certificate".into(),
        })));
    }
    let branch = admission.effect_branch(proposal.branch_id);
    let scope = match authorize_effects_in_branch(
        db,
        book,
        &req.capability,
        proposal.principal_ref,
        proposal,
        planning,
        branch,
    )? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // Complete carrying history can be hydrated before member preparation.
    // Admit that source observation here too, for direct, plan and batch
    // entrypoints. Only the private draft token permits named-source planning
    // under its original branch-confined capability instead of general Read.
    let draft_application_reversal = matches!(
        admission,
        Admission::PlanDraft(_) | Admission::Promote(_) | Admission::ScratchDraft(_)
    ) && crate::carrying::is_application_reversal(proposal);
    if crate::carrying::is_source_bound(proposal)
        || crate::carrying::is_carrying_transfer(proposal)
        || draft_application_reversal
    {
        if admission.admits_confined_draft_sources(&req.capability) {
            // Do not assume a caller used a preparation factory: native
            // drafts may contain hand-built proposals. All named Rates must
            // pass the same typed disclosure gate before hydrating history.
            if let Some(totals) = &proposal.base_totals {
                if totals.rate_doc_oids.len() > fa_model::limits::MAX_RATE_DOCS {
                    return Ok(Err(Refusal::new(
                        code::SETTLE_SHAPE,
                        exit::REFUSAL,
                        "draft settlement exceeds the Rate document bound",
                        "plan §5.7 / §15.2 (bounded typed source derivation)",
                        "use at most max_rate_docs retained Rate documents",
                    )));
                }
                for oid in &totals.rate_doc_oids {
                    if let Err(refusal) = crate::redaction::admit_draft_source_record(
                        db,
                        book,
                        &req.capability,
                        *oid,
                        crate::redaction::DraftSourceKind::FxRate,
                    )? {
                        return Ok(Err(refusal));
                    }
                }
            }
        } else if let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)? {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(scope))
}

/// Admit the actual native effects before reading accounting metadata.
/// Automatic System attribution does not grant authority: its executor is
/// the capability holder, including the Human opening a period atomically.
pub(crate) fn authorize_effects<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    principal: VId,
    proposal: &EntryPayload,
    planning: bool,
) -> Outcome<Option<fa_policy::AccountScope>> {
    authorize_effects_in_branch(
        db,
        book,
        capability,
        principal,
        proposal,
        planning,
        proposal.branch_id,
    )
}

/// The amounts a capability's ceilings bound, each with its leg's ordinal:
/// every leg's own amount and, under the carrying settlement laws, the
/// functional value at which a foreign leg relieves its item. No
/// functional-currency leg repeats that value, so a token limited to less
/// than the relieved carrying value must meet it here.
fn ceiling_amounts(proposal: &EntryPayload) -> Vec<(usize, (fa_money::UnitId, i128))> {
    let relieves = proposal.base_totals.as_ref().is_some_and(|totals| {
        matches!(
            crate::fx::FxLawId::from_oid(&totals.fx_law_oid),
            Some(
                crate::fx::FxLawId::SettlementCarryingBasis
                    | crate::fx::FxLawId::SettlementAllocatedCarrying
            )
        )
    });
    let mut amounts = Vec::with_capacity(proposal.legs.len());
    for (ordinal, leg) in proposal.legs.iter().enumerate() {
        amounts.push((ordinal, (leg.amount.unit, leg.amount.mantissa)));
        if relieves
            && let Some(base) = leg.base_amount
            && base.unit != leg.amount.unit
        {
            amounts.push((ordinal, (base.unit, base.mantissa)));
        }
    }
    amounts
}

/// Only a private draft admission token substitutes its verified logical
/// branch for the proposal's eventual trunk destination. It grants neither a
/// new capability nor any exception to the other posting laws.
pub(crate) fn authorize_effects_in_branch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    principal: VId,
    proposal: &EntryPayload,
    planning: bool,
    branch: Id128,
) -> Outcome<Option<fa_policy::AccountScope>> {
    let (ordinals, explicit): (Vec<usize>, Vec<(fa_money::UnitId, i128)>) =
        ceiling_amounts(proposal).into_iter().unzip();
    let admit_base = if planning {
        fa_policy::admit_base_for_plan
    } else {
        fa_policy::admit_base_for_post
    };
    if let Err(mut denial) = admit_base(
        capability,
        &fa_policy::Intent {
            principal,
            trunk: proposal.branch_id == Id128::TRUNK,
            op: fa_policy::Op::Post,
            book: book.book_id,
            legs: &explicit,
        },
    ) {
        if let fa_policy::Denial::CeilingExceeded { leg, .. }
        | fa_policy::Denial::UnboundedUnit { leg, .. } = &mut denial
            && let Some(ordinal) = ordinals.get(*leg)
        {
            *leg = *ordinal;
        }
        return Ok(Err(policy::refusal_in(book, &denial)));
    }
    if let Err(denial) = fa_policy::require_class(capability, Some(proposal.class)) {
        return Ok(Err(policy::refusal(&denial)));
    }
    let current = match policy::current_at(db, book, capability)? {
        Ok(current) => current,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let scope = policy::account_scope(db, book, &current)?;
    if let Err(denial) =
        policy::payload_reach_in_branch(capability, book, proposal, scope.as_ref(), branch)
    {
        return Ok(Err(policy::refusal(&denial)));
    }
    Ok(Ok(scope))
}

pub(crate) fn proposal_write_refusal(
    error: fa_model::EntryError,
    structure_cite: &'static str,
    structure_fix: &'static str,
) -> Refusal {
    if matches!(
        error,
        fa_model::EntryError::Invalid {
            what: "schema_minor",
            ..
        }
    ) {
        Refusal::new(
            code::FUTURE_SCHEMA_MINOR,
            exit::REFUSAL,
            error.to_string(),
            "Appendix A fa:entry:v1 additive-minor law (fa-hoi5: only entries written at schema minors this build knows may be sealed)",
            "write the minor this build knows; register the extension first",
        )
    } else {
        Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            error.to_string(),
            structure_cite,
            structure_fix,
        )
    }
}

/// Reject malformed or foreign intents before admission observes policy or
/// hydrates history, including through the asynchronous compound entrypoints.
pub(super) fn validate_post_coordinate(
    book: &BookContext,
    proposal: &EntryPayload,
) -> Result<(), Refusal> {
    proposal.validate_for_write().map_err(|error| {
        proposal_write_refusal(
            error,
            "Appendix A fa:entry:v1",
            "fix the named field and resubmit",
        )
    })?;
    if proposal.book_id != book.book_id {
        return Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the intent names book {} but this book is {}",
                proposal.book_id.to_hex(),
                book.book_id.to_hex()
            ),
            "plan §2.2 (an entry belongs to exactly one book)",
            "set book_id to this book's id (fa book info --json) or open the book the intent names",
        ));
    }
    if proposal.branch_id != Id128::TRUNK {
        return Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the intent names branch {}, but only trunk is writable in this slice",
                proposal.branch_id.to_hex()
            ),
            "plan Appendix H (branches: interim posture = intent-log drafts)",
            "set branch_id to trunk; work off trunk goes in a draft (fa draft new <name>, then fa draft plan <name> --intent <file>) or a scenario (fa scenario fork <name>), intent logs a book keeps beside trunk; a draft reaches trunk only when it is promoted",
        ));
    }
    if proposal.class == EntryClass::SCHEDULE_CONTROL {
        return Err(Refusal::new(
            code::CANCEL_BY_KERNEL,
            exit::USAGE,
            "a ScheduleControl entry (a schedule's cancellation) is journaled by the kernel, never posted",
            "plan §7.6 (cancelled by lineage), FA-INV-08",
            "reverse the scheduled target with a Reversal; its commit journals the cancellation",
        ));
    }
    if proposal.class.is_control() {
        return Err(Refusal::new(
            code::CONTROL_VIA_POST,
            exit::USAGE,
            format!(
                "`{}` is a control class",
                proposal.class.name().unwrap_or("?")
            ),
            "plan §8.1",
            "use `fa period <transition>` or `fa chart import`; control records are not posted",
        ));
    }
    Ok(())
}

/// Read a committed entry back by its derived identity.
pub fn read_entry<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
) -> Result<Option<(Entry, CommitSeq)>, KernelError> {
    let at = db.frontier()?;
    db.vertex_at(vid, at)?
        .map(|row| {
            crate::entry_storage::decode_at(db, &row, at).map(|entry| (entry, row.created_at))
        })
        .transpose()
}

/// [`read_entry`] through the snapshot at `seq`: an entry recorded after
/// `seq` does not exist there, so its payload is never loaded or decoded
/// (a `known_at`-pinned read observes nothing past its pin).
pub fn read_entry_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    seq: CommitSeq,
) -> Result<Option<(Entry, CommitSeq)>, KernelError> {
    db.vertex_at(vid, seq)?
        .map(|row| {
            crate::entry_storage::decode_at(db, &row, seq).map(|entry| (entry, row.created_at))
        })
        .transpose()
}

/// The entry a report cites. Ledgers, certificates and refusals name an entry
/// by its digest, because the digest is what they can prove; this leads back
/// to the entry itself. There is no index over digests, so every entry
/// recorded up to `seq` is read.
pub fn entry_by_digest_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    digest: &[u8; 32],
    seq: CommitSeq,
) -> Result<Option<VId>, KernelError> {
    for row in crate::op_witness::vertices_at(db, seq)? {
        if row.labels.contains(&label::ENTRY)
            && crate::entry_storage::decode_at(db, &row, seq)?.entry_digest == *digest
        {
            return Ok(Some(row.vid));
        }
    }
    Ok(None)
}

/// Decode an entry row bound to its mirrors (CobaltGull 3610): the payload
/// must agree with the `_fa_effective_day` mirror on the row and, leg by
/// leg, with each leg vertex's `account_ref` mirror, with no mirror past
/// its last leg — exactly what a scope admission reads. Any disagreement is
/// corruption, raised before the payload drives an effect, for every
/// caller: the mirrors are what scoped tokens are admitted by.
pub(crate) fn checked_entry<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
) -> Result<(Entry, CommitSeq), KernelError> {
    let entry = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    checked_entry_with(row, entry, |vid| Ok(db.vertex(vid)?))
}

/// [`checked_entry`] for a row a posting transaction read. A leg mirror is
/// read from the committed basis exactly as before; only a leg absent there
/// (an entry an earlier member of the same batch staged, plan §5.8) is read
/// from the transaction's staged effects. A committed entry's legs never
/// add a witness, so a single post records exactly the witnesses it did.
pub(crate) fn checked_entry_staged<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    row: &VertexRow,
) -> Result<(Entry, CommitSeq), KernelError> {
    checked_entry_staged_counted(txn, db, row, &mut SettlementWork::default())
}

pub(super) fn checked_entry_staged_counted<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    row: &VertexRow,
    work: &mut SettlementWork,
) -> Result<(Entry, CommitSeq), KernelError> {
    work.target_entries_checked += 1;
    let entry = crate::entry_storage::decode_staged(txn, db, row)?;
    checked_entry_with(row, entry, |vid| {
        work.target_leg_mirrors_checked += 1;
        match db.vertex(vid)? {
            Some(leg) => Ok(Some(leg)),
            None => Ok(txn.vertex(db, vid)?),
        }
    })
}

fn checked_entry_with(
    row: &VertexRow,
    entry: Entry,
    mut leg_row: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<(Entry, CommitSeq), KernelError> {
    let recorded_at = row.created_at;
    let drift = |what: String| {
        KernelError::Corrupt(format!(
            "entry {:032x}: {what} disagrees with its payload; its mirrors drifted",
            row.vid.0
        ))
    };
    let expects_undated_mirror = (entry.schema_major() == fa_model::SCHEMA_MAJOR_SCOPE_AWARE
        && entry.posting_date().is_none())
        || matches!(
            entry.proposal.origin,
            fa_model::EntryOrigin::Control {
                control_kind: fa_model::ControlKind::PERIOD_CREATION,
                ..
            }
        );
    match (
        expects_undated_mirror,
        prop(row, property::FA_EFFECTIVE_DAY),
    ) {
        (true, None) => {}
        (false, Some(CanonicalScalar::Int(d)))
            if *d == i64::from(entry.proposal.effective_date.0) => {}
        (_, other) => return Err(drift(format!("the _fa_effective_day mirror {other:?}"))),
    }
    let legs = &entry.proposal.legs;
    for k in 0..=legs.len() {
        let ordinal =
            u16::try_from(k).map_err(|_| KernelError::Corrupt("more than u16 legs".into()))?;
        let leg_row = leg_row(leg_vid(row.vid, ordinal))?;
        let mirrored = leg_row
            .as_ref()
            .and_then(|r| prop(r, property::ACCOUNT_REF));
        match (legs.get(k), mirrored) {
            (Some(leg), Some(CanonicalScalar::Bytes(b)))
                if b.as_slice() == &leg.account_ref.0.to_le_bytes()[..] => {}
            (None, None) => {}
            (_, other) => return Err(drift(format!("leg {k}'s account_ref mirror {other:?}"))),
        }
    }
    Ok((entry, recorded_at))
}

/// Decode an entry row's payload, verifying its digests.
pub(crate) fn entry_of(row: &VertexRow) -> Result<(Entry, CommitSeq), KernelError> {
    let payload = match prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice().to_vec(),
        other => {
            return Err(KernelError::Corrupt(format!(
                "entry _fa_payload: {other:?}"
            )));
        }
    };
    Ok((Entry::decode(&payload)?, row.created_at))
}
