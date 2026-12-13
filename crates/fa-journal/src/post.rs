//! The post pipeline (plan §5.1, §5.10, §7.3, §8.4): resolve → laws → commit.
//!
//! Order matters and is the point: nothing is staged until every law has
//! passed inside the transaction that read the witnesses it depends on. The
//! period's state is read through the transaction (a point-read witness), so
//! a close that commits first makes this post a first-committer-wins
//! conflict — exit 6, retry with a fresh read — never a post that slipped
//! into a closed period.
//!
//! Supported subset (plan §18.1 rule: a subset of the final abstraction,
//! never a substitute): this slice admits `Original`, `Adjusting`,
//! `Reversal` — with the exact side-swap law against a witnessed target and
//! an identity derived from the target, so one reversal per target — and the
//! two-phase pair of plan §5.4: `Pending` (reserves; never posts) and
//! `Resolution` (`Posts { source_ordinals }` draws a balanced sub-vector leg
//! by leg from the witnessed pending entry; `Voids` releases everything),
//! with the identity `H("fa:vid:resolution:v1" ‖ pending_vid)` so a pending
//! entry has exactly one resolution. A timed `Pending` anchors its deadline
//! on the latest TimeEvidence tick, witnessed here; a `Posts` on a hold a
//! committed tick has made due is refused; `Expires` is minted only by the
//! expiry sweep (`crate::sweep`), never posted.
//! Application (plan §5.7): a leg's `settles` apply it to witnessed open
//! target legs (same account and unit, opposite side) within their open
//! amount, creating SETTLES edges and moving the target leg's `applied`
//! mirror by compare-and-set; reversing an applying entry emits the exact
//! derived UNSETTLES effects, and an entry with live applications against
//! it is not reversed. A Resolution(Posts) can settle open items with its
//! actual posted sub-vector while releasing the entire reservation in the
//! same transaction; Pending legs never apply. Reserved availability (plan §5.4, §5.5 interim
//! R-ESC): every limited account the entry moves is judged on its
//! `LimitCell`, read as a point witness and moved by compare-and-set on its
//! generation — pending outflows reserve, pending inflows never finance, a
//! resolution releases its hold's full original legs. `Migration` (plan
//! §8.6): a chunk of an open `MigrationRun`, named by its origin, in the
//! run's Opening period (dated on the run's opening date) or a period its
//! body declares (for `FullDetail`, also the special periods between them),
//! identified by `H("fa:vid:migration-entry:v1" ‖ book ‖ run ‖ key)`, and
//! staged invisible until the run's Finalize (`migration::visible_at`). A
//! chunk carries no `settles`; once its run is Finalized, a counting chunk's
//! legs are open items (ruling 3733). `Allocation` redistributes an explicit
//! native amount under a registered law and a committed driver Workpaper
//! (`crate::allocation`); all targets, including zero shares, are witnessed.
//! Its exact side-swap is reversible. Every other registered
//! class is refused with the bead that lands it; no class passes through a
//! generic two-leg check.

use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet};

use fa_model::Id128;
use fa_model::SealKey;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, Disposition, Entry, EntryClass, EntryOrigin, EntryPayload, EntryRef, Pending,
    SupersessionKind, entry_vid, migration_entry_vid, period_vid,
};
use fa_money::Side;
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::{Admissibility, Decision};
use fa_time::resolve_period;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::entity;
use crate::evidence::{evidence_edges, resolve_evidence};
use crate::genesis::{BookContext, UnitPolicy};
use crate::limit;
use crate::migration;
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, Why, code, exit};
use crate::rows::{
    AccountRow, applied_witness, edge_id, leg_vid, mantissa_scalar, prop, replacement_vid,
    resolution_vid, reversal_vid, state_from_scalar,
};
use crate::schedule;
use crate::sweep;

/// The capability a post is authorized under: Steward's typed object
/// (holder, profile, ops, per-unit ceilings, a declared CommitSeq expiry,
/// issuer), defined and judged in the laws layer (`fa-policy`, bead fa-llx).
pub use fa_policy::Capability;

/// One post. **Trust boundary:** `proposal.principal_ref` and `capability`
/// are the caller's claims; the kernel checks that they agree (the
/// capability's holder is the principal) and judges the capability, but it
/// does not authenticate. In the embedded posture the calling process is the
/// principal's own agent and that claim is trusted; the daemon/MCP posture must
/// bind both from an authenticated session before calling `post` (Steward,
/// bead fa-llx). The kernel never authenticates a caller itself.
#[derive(Clone, Debug)]
pub struct PostRequest {
    pub proposal: EntryPayload,
    pub approvals: Vec<ApprovalRef>,
    pub capability: Capability,
    /// The dry-run certificate the plan was approved under, bound in the envelope.
    pub plan_certificate: Option<fa_model::Oid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Posted {
    Committed {
        entry_ref: EntryRef,
        recorded_at: CommitSeq,
        period: String,
    },
    /// The same intent was already recorded (same identity, same proposal
    /// digest); this is that outcome. Nothing was written.
    AlreadyRecorded {
        entry_ref: EntryRef,
        recorded_at: CommitSeq,
    },
}

impl Posted {
    #[must_use]
    pub fn entry_ref(&self) -> EntryRef {
        match self {
            Self::Committed { entry_ref, .. } | Self::AlreadyRecorded { entry_ref, .. } => {
                *entry_ref
            }
        }
    }

    #[must_use]
    pub fn recorded_at(&self) -> CommitSeq {
        match self {
            Self::Committed { recorded_at, .. } | Self::AlreadyRecorded { recorded_at, .. } => {
                *recorded_at
            }
        }
    }

    /// The period a fresh commit landed in; `None` for a recorded outcome.
    #[must_use]
    pub fn period(&self) -> Option<&str> {
        match self {
            Self::Committed { period, .. } => Some(period),
            Self::AlreadyRecorded { .. } => None,
        }
    }
}

/// Pure kernel decision entry point for Appendix C admissibility (`fa-nfq`):
/// evaluates the exact four-stage period-law gate used by `prepare_post_in`
/// and `sweep` over `(class, state, family, kind, pre_opening)`.
#[must_use]
pub fn decide_admissibility_cell(
    matrix: &Admissibility,
    class: &str,
    state: fa_time::PeriodState,
    family: fa_registry::DispositionFamily,
    kind: fa_time::PeriodKind,
    pre_opening: bool,
) -> Option<Decision> {
    if let Some(rule) = matrix.kind_rule(kind)
        && !rule.admits(class)
    {
        return Some(Decision::Refuse);
    }
    if pre_opening
        && let Some(rule) = matrix.pre_opening()
        && rule.kinds.contains(&kind)
        && !rule.admits(class)
    {
        return Some(Decision::Refuse);
    }
    if let Some(rule) = matrix.special_period_rule(kind)
        && !rule.admits(class)
    {
        return Some(Decision::Refuse);
    }
    match family {
        fa_registry::DispositionFamily::Expires if class == "Resolution" => {
            matrix.decide_expires(state).cloned()
        }
        fa_registry::DispositionFamily::Expires | fa_registry::DispositionFamily::Voids => {
            matrix.decide_disposition(class, state, true)
        }
        fa_registry::DispositionFamily::Standard => matrix.decide_disposition(class, state, false),
    }
}

/// An admitted retry is already complete; a fresh post retains the actual
/// substrate transaction until its caller chooses to commit or abort it.
#[derive(Debug)]
#[must_use]
pub enum PostPreparation {
    AlreadyRecorded(Posted),
    Ready(Box<PreparedPost>),
}

/// A sealed post and its original read witnesses. Fields stay private so a
/// caller cannot replace the acting capability, proposal, or transaction.
/// Dropping this value abandons the staged write and releases its pin.
#[derive(Debug)]
#[must_use]
pub struct PreparedPost {
    txn: WriteTxn,
    request: PostRequest,
    entry: Entry,
    entry_ref: EntryRef,
    period: String,
    /// The period's vertex, whose state the preparation witnessed: a
    /// lost commit reads it again to say whether that state moved.
    period_vertex: VId,
    /// Immutable rows already authenticated by the FX reversal ancestry walk.
    /// Their point-conflict refusal precedes the additional aggregate guard.
    valuation_ancestors: Vec<VertexRow>,
    /// Foreign application ancestry requires its own complete publication;
    /// a dedicated singleton draft preserves that boundary. Compound
    /// protocols do not carry staged base components.
    foreign_application_chain: bool,
    security_policy_epoch: u64,
    effects_digest: [u8; 32],
    identity: Identity,
    seal_key: SealKey,
    paired_reversal: Option<PairMember>,
    template_tracker: crate::batch::TemplateByteTracker,
    /// True when preparation staged only unconditional vertex/edge creations,
    /// so publication may use [`WriteTxn::commit_append_only_rebased`].
    append_only: bool,
    /// Prepared by [`prepare_plan`] for a dry run: never published.
    planning: bool,
    settlement_work: SettlementWork,
}

/// Work performed to authenticate settlement targets during this preparation.
/// The counts describe real target reads, not elapsed-time estimates. A target
/// shared by many applying legs is decoded and checked once per transaction
/// preparation; every application's handle, amount and dimensions are still
/// judged separately.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettlementWork {
    pub target_entries_checked: usize,
    /// Maximum decoded targets retained together, before their final use.
    pub peak_cached_target_entries: usize,
    /// Includes the absent leg immediately past each target's final ordinal.
    pub target_leg_mirrors_checked: usize,
    /// Includes the absent terminal successor that witnesses live lineage.
    pub reversal_points_checked: usize,
    /// Outgoing settlements folded to find each target leg's capacity once.
    pub target_settlement_links_checked: usize,
}

/// The earlier member staged in this exact transaction. Its capability is
/// rechecked at publication along with the final member's capability.
#[derive(Clone, Debug)]
struct PairMember {
    capability: Capability,
    entry: Entry,
    entry_ref: EntryRef,
    period: String,
    effects_digest: [u8; 32],
}

/// Only the pair API supplies this context. A recorded reversal permits
/// outcome lookup, never a new replacement in a later commit.
enum ReplacementBasis {
    Staged(Box<PreparedPost>),
    Recorded {
        request: Box<PostRequest>,
        posted: Posted,
    },
}

impl ReplacementBasis {
    fn proposal(&self) -> &EntryPayload {
        match self {
            Self::Staged(prepared) => &prepared.entry.proposal,
            Self::Recorded { request, .. } => &request.proposal,
        }
    }

    fn recorded_at(&self) -> Option<CommitSeq> {
        match self {
            Self::Staged(_) => None,
            Self::Recorded { posted, .. } => Some(posted.recorded_at()),
        }
    }
}

/// Admit an aggregate-derived effect only at the exact prefix it observed
/// (plan §5.10). Call after current authorization, immediately before native
/// publication while retaining the exclusive `&mut Database`; never refresh
/// the prepared transaction to make an old fold appear current. Point-only
/// effects do not acquire this conservative whole-prefix dependency.
pub fn check_aggregate_basis(expected: CommitSeq, actual: CommitSeq) -> Result<(), Refusal> {
    if expected == actual {
        return Ok(());
    }
    Err(Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        format!(
            "the complete aggregate basis {} differs from the publication frontier {}",
            expected.0, actual.0
        ),
        "plan §5.10 (aggregate dependencies require the exact observed committed prefix)",
        "prepare and review the aggregate operation again at the current prefix; do not refresh its old witnesses or silently reuse changed approvals",
    ))
}

/// The embedded intent dependency law, parsed once per process: every post
/// asks it, and parsing it costs about a millisecond (fa-rcw1's profile).
fn intent_dependencies() -> Result<&'static fa_registry::IntentDependencies, KernelError> {
    static DEPENDENCIES: std::sync::OnceLock<Result<fa_registry::IntentDependencies, String>> =
        std::sync::OnceLock::new();
    DEPENDENCIES
        .get_or_init(|| fa_registry::IntentDependencies::embedded().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| KernelError::Corrupt(e.clone()))
}

/// Fold-derived PostEntry families admitted by the current kernel. Other
/// intents retain their own protocols; this does not enable a new family.
pub(crate) fn requires_aggregate_basis(proposal: &EntryPayload) -> Result<bool, KernelError> {
    let dependency = intent_dependencies()?
        .get("PostEntry", Some(proposal.class.0))
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    Ok(dependency == fa_registry::DependencyClass::Aggregate
        || crate::revaluation::is_source_bound(proposal)
        || crate::carrying::is_source_bound(proposal)
        || crate::carrying::has_allocated_basis(proposal)
        || crate::disposal::has_basis(proposal)
        || crate::asset_cost::has_basis(proposal)
        || (proposal.class == EntryClass::REVERSAL
            && proposal.base_totals.as_ref().is_some_and(|total| {
                proposal
                    .legs
                    .iter()
                    .any(|leg| leg.amount.unit.0 != total.unit_id)
            }))
        || proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION))
}

impl PreparedPost {
    /// The committed prefix against which all laws and witnesses were read.
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        self.txn.basis()
    }

    #[must_use]
    pub fn settlement_work(&self) -> SettlementWork {
        self.settlement_work
    }

    pub(crate) fn compound_carrying_refusal(&self) -> Option<Refusal> {
        self.foreign_application_chain
            .then(crate::carrying::unsupported_reversal_compound)
    }

    pub(crate) fn entry(&self) -> &Entry {
        &self.entry
    }

    pub(crate) fn paired_entry(&self) -> Option<(&Entry, &str)> {
        self.paired_reversal
            .as_ref()
            .map(|member| (&member.entry, member.period.as_str()))
    }

    /// The complete native pair remains one prepared operation when a draft
    /// attaches its outcome and lifecycle record. Neither member is exposed
    /// as an independently publishable batch member.
    pub(crate) fn paired_refs(&self) -> Option<[EntryRef; 2]> {
        self.paired_reversal
            .as_ref()
            .map(|member| [member.entry_ref, self.entry_ref])
    }

    pub(crate) fn transaction(&self) -> &WriteTxn {
        &self.txn
    }

    pub(crate) fn pair_transaction_parts(
        &mut self,
    ) -> Result<(&mut WriteTxn, &mut crate::batch::TemplateByteTracker), KernelError> {
        if self.paired_reversal.is_none() {
            return Err(KernelError::Corrupt(
                "a correction draft requires one complete prepared replacement pair".into(),
            ));
        }
        // The attached draft state CAS is not an append-only journal write.
        self.append_only = false;
        Ok((&mut self.txn, &mut self.template_tracker))
    }

    pub(crate) fn period(&self) -> &str {
        &self.period
    }

    pub(crate) fn security_policy_epoch(&self) -> u64 {
        self.security_policy_epoch
    }

    pub(crate) fn effects_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(self
            .paired_reversal
            .as_ref()
            .map_or(self.effects_digest, |first| {
                fa_model::domain_digest(
                    b"fa:replacement-effects:v1",
                    &[&first.effects_digest, &self.effects_digest],
                )
            }))
    }

    /// Only the verified planning path appends its immutable graph evidence
    /// after comparing the actual accounting effect. The original witnesses
    /// and exact prepared Entry remain in this same transaction.
    pub(crate) fn retain_plan<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        batch: WriteBatch,
    ) -> Result<(), KernelError> {
        self.append_only = false;
        self.txn.write_ordered(db, vec![batch])?;
        Ok(())
    }

    /// Release the prepared transaction without publishing any effects.
    pub fn abort(self) {
        self.txn.abort();
    }

    /// Hand a batch member's staged transaction to the next member (plan
    /// §5.8), keeping what the batch commit reports for this member.
    pub(crate) fn into_member(
        self,
        planning: bool,
        proofs: crate::batch::AggregateProofs,
        admission: Admission,
    ) -> Result<(WriteTxn, BatchMember, crate::batch::TemplateByteTracker), KernelError> {
        let aggregate = match requires_aggregate_basis(&self.request.proposal) {
            Ok(aggregate) => aggregate,
            Err(error) => {
                self.txn.abort();
                return Err(error);
            }
        };
        let independent_carrying =
            proofs.carrying.is_some() && crate::carrying::is_source_bound(&self.request.proposal);
        let singleton_carrying_reversal = proofs.carrying_reversal.is_some()
            && crate::carrying::is_application_reversal(&self.request.proposal);
        let independent_disposal =
            proofs.disposal.is_some() && crate::disposal::has_basis(&self.request.proposal);
        let independent_asset_charge =
            proofs.asset_charge.is_some() && crate::asset_cost::has_basis(&self.request.proposal);
        let singleton_closing = (proofs.closing.is_some() || proofs.case_closing.is_some())
            && self.request.proposal.class == EntryClass::CLOSING;
        let independent_revaluation =
            proofs.revaluation.is_some() && self.request.proposal.class == EntryClass::REVALUATION;
        // The posting pipeline has already witnessed the exact side-swap
        // and staged its recorded UNSETTLES effects. Ordinary quoted FX and
        // legacy carrying undos therefore compose through those transactional
        // ancestry and application mirrors, including an earlier staged
        // Original. They never derive a new valuation from another member.
        // Other aggregate protocols still require their own proofs, and
        // stage_batch retains and checks the complete prefix guard.
        let recorded_fx_undo = self.request.proposal.class == EntryClass::REVERSAL
            && !crate::carrying::has_allocated_basis(&self.request.proposal)
            && !crate::revaluation::is_source_bound(&self.request.proposal)
            && !crate::disposal::has_basis(&self.request.proposal)
            && !crate::asset_cost::has_basis(&self.request.proposal)
            && !self.request.proposal.extensions.iter().any(|(tag, _)| {
                *tag == fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION
                    || *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION
            })
            && self
                .request
                .proposal
                .base_totals
                .as_ref()
                .is_some_and(|total| {
                    matches!(
                        crate::fx::FxLawId::from_oid(&total.fx_law_oid),
                        Some(
                            crate::fx::FxLawId::SpotClose
                                | crate::fx::FxLawId::PeriodAverage
                                | crate::fx::FxLawId::SettlementCarryingBasis
                        )
                    )
                });
        // A case's PPA members have already passed case membership and the
        // retained-earnings role fold in prepare_post_in. They share one
        // committed basis; stage_batch retains the aggregate dependency and
        // checks it again at publication. The unforgeable Case token keeps
        // this exception out of ordinary batches and scenario templates.
        let case_adjustment = matches!(admission, Admission::Case(_))
            && self.request.proposal.class == EntryClass::PRIOR_PERIOD_ADJUSTMENT;
        if self.planning != planning
            || self.paired_reversal.is_some()
            || (aggregate
                && !independent_carrying
                && !singleton_carrying_reversal
                && !independent_disposal
                && !independent_asset_charge
                && !singleton_closing
                && !independent_revaluation
                && !recorded_fx_undo
                && !case_adjustment)
        {
            self.txn.abort();
            return Err(KernelError::Corrupt(
                "a preparation joins only a matching batch execution mode; replacement pairs and fold-derived entries have separate protocols".into(),
            ));
        }
        Ok((
            self.txn,
            BatchMember {
                entry_ref: self.entry_ref,
                period: self.period,
            },
            self.template_tracker,
        ))
    }

    /// Publish once through the ordinary substrate validator. Expiry is
    /// judged again at the current frontier, without refreshing any of the
    /// preparation's revocation, policy, period, or accounting witnesses.
    pub async fn commit<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
    ) -> Outcome<Posted> {
        self.commit_in(db, ctx, None, None).await
    }

    /// [`Self::commit`] through the substrate's production crash-point seam
    /// (`WriteTxn::commit_with_crash`), for the lab campaign that crashes a
    /// post's publication at each registered point and checks the book after
    /// reopening (fa-0fl). `None` is `commit`: both run this one path.
    #[doc(hidden)]
    pub async fn commit_with_crash<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<Posted> {
        self.commit_in(db, ctx, crash_at, None).await
    }

    /// `capacity` is the owner's carried register-capacity summary, which
    /// admits the post without a book scan where it proves the effects fit
    /// (fa-rcw1), or `None` to admit by the book scan alone.
    pub(crate) async fn commit_in<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        crash_at: Option<fgdb::CrashPoint>,
        capacity: Option<&mut Option<crate::register_capacity::CapacityHistory>>,
    ) -> Outcome<Posted> {
        let commit = ctx.commit();
        commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
        let Self {
            mut txn,
            request,
            entry,
            entry_ref,
            period,
            period_vertex,
            valuation_ancestors,
            foreign_application_chain: _,
            security_policy_epoch: _,
            effects_digest: _,
            identity,
            seal_key,
            paired_reversal,
            template_tracker: _,
            append_only,
            planning,
            settlement_work: _,
        } = self;
        if planning {
            txn.abort();
            return Err(KernelError::Corrupt(
                "a dry-run preparation is never published; commit a plan through commit_plan"
                    .into(),
            ));
        }
        if let Some(member) = &paired_reversal
            && let Err(d) = fa_policy::current(&member.capability, db.frontier()?)
        {
            txn.abort();
            return Ok(Err(policy::refusal(&d)));
        }
        if let Err(d) = fa_policy::current(&request.capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(policy::refusal(&d)));
        }
        let admitted = if txn.basis() != db.frontier()? {
            // A carried summary proves only its prepared prefix. When an
            // intervening publication moved the frontier, recheck the final
            // effects there without refreshing the original witnesses.
            let mut capacity_entries = vec![(entry_ref.vid, &entry)];
            if let Some(member) = &paired_reversal {
                capacity_entries.push((member.entry_ref.vid, &member.entry));
            }
            crate::register_capacity::admit_publication(
                db,
                ctx,
                entry.proposal.book_id,
                &capacity_entries,
            )?
        } else if paired_reversal.is_none() && entry.proposal.class != EntryClass::RESOLUTION {
            match capacity {
                Some(history) => crate::register_capacity::admit_addition_carried(
                    &txn,
                    db,
                    ctx,
                    entry_ref.vid,
                    &entry,
                    history,
                )?,
                None => crate::register_capacity::admit_addition(
                    &txn,
                    db,
                    ctx,
                    std::iter::empty(),
                    entry_ref.vid,
                    &entry,
                )?,
            }
        } else {
            let accounts = crate::register_capacity::accounts(
                std::iter::once(&entry.proposal)
                    .chain(paired_reversal.iter().map(|m| &m.entry.proposal)),
            );
            let staged = paired_reversal
                .iter()
                .map(|m| m.entry_ref.vid)
                .chain(std::iter::once(entry_ref.vid));
            match capacity {
                Some(history) => crate::register_capacity::admit_carried(
                    &txn,
                    db,
                    ctx,
                    entry.proposal.book_id,
                    &accounts,
                    staged,
                    history,
                )?,
                None => crate::register_capacity::admit(
                    &txn,
                    db,
                    ctx,
                    entry.proposal.book_id,
                    &accounts,
                    staged,
                )?,
            }
        };
        if let Err(refusal) = admitted {
            // Two individually fitting preparations may compete for the
            // remaining capacity. Preserve that race's conflict contract;
            // a fresh retry then receives the ordinary capacity refusal.
            let refusal = if refusal.code == code::REGISTER_CAPACITY
                && txn.basis() != db.frontier()?
            {
                Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!(
                        "a publication after prepared prefix {} exhausted register capacity: {}",
                        txn.basis().0,
                        refusal.message
                    ),
                    "plan §5.2 (register capacity at publication)",
                    "re-plan against the current journal; reduce gross activity or resolve existing holds in the affected period if the fresh plan exceeds register capacity",
                )
            } else {
                refusal
            };
            txn.abort();
            return Ok(Err(refusal));
        }
        let aggregate = requires_aggregate_basis(&request.proposal)?;
        if aggregate && let Err(refusal) = check_aggregate_basis(txn.basis(), db.frontier()?) {
            // A foreign reversal also guards against a newly appended item
            // allocation, which need not mutate its original source. Preserve
            // the older point-witness conflict when an authenticated ancestor
            // itself changed; unchanged ancestors still fail the prefix guard.
            // Neither case refreshes the transaction or publishes its effects.
            for ancestor in &valuation_ancestors {
                commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
                if db.vertex(ancestor.vid)?.as_ref() != Some(ancestor) {
                    let conflict = period_state_changed(db, period_vertex, &period, txn.basis())?
                        .unwrap_or_else(|| Refusal::new(
                            code::CONFLICT,
                            exit::CONFLICT,
                            format!(
                                "a concurrent commit changed the witnessed FX valuation ancestor {:032x}",
                                ancestor.vid.0,
                            ),
                            "FG-LAW-FCW-01 (first committer wins)",
                            "re-plan and retry from the original valuation's current authenticated history",
                        ));
                    txn.abort();
                    return Ok(Err(conflict));
                }
            }
            txn.abort();
            return Ok(Err(refusal));
        }
        let prepared_at = txn.basis();
        let committed = if append_only && !aggregate && crash_at.is_none() {
            txn.commit_append_only_rebased(db, &commit, 65_536).await
        } else {
            txn.commit_with_crash(db, &commit, crash_at).await
        };
        match committed {
            Ok(seq) => Ok(Ok(Posted::Committed {
                entry_ref,
                recorded_at: seq,
                period,
            })),
            Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
                if let Some(changed) =
                    period_state_changed(db, period_vertex, &period, prepared_at)?
                {
                    return Ok(Err(changed));
                }
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!("a concurrent commit invalidated a witness this post read: {detail}"),
                    "FG-LAW-FCW-01 (first committer wins)",
                    "re-plan and retry; if a close or a policy activation won, the period-law or stale-approval refusal will say so",
                )))
            }
            Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
                if let Some(changed) =
                    period_state_changed(db, period_vertex, &period, prepared_at)?
                {
                    return Ok(Err(changed));
                }
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    "a concurrent commit modified a guarded ledger state (limit, applied balance, or schedule cursor) before this post committed",
                    "FG-LAW-FCW-01 (first committer wins)",
                    "re-plan and retry against the current frontier",
                )))
            }
            Err(WriteTxnError::Write(
                fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
            )) => {
                // Lost the identity race: the recorded outcome if it is the
                // same intent, a conflict if it is not. A scoped token cannot
                // judge the winner's scope without loading it, so it gets the
                // conflict unread (WhiteCreek 3584); its retry decides from
                // metadata.
                // Recognizing only the last member after a race could
                // accept a different first member. Retry a pair as a pair.
                if request.capability.is_scoped() || paired_reversal.is_some() {
                    return Ok(Err(identity_conflict(identity, entry_ref.vid)));
                }
                match db.vertex(entry_ref.vid)? {
                    Some(row) => {
                        let (recorded, _) = checked_entry(db, &row)?;
                        if matches!(identity, Identity::Reversal | Identity::Resolution)
                            && (recorded.proposal.idempotency_key
                                != request.proposal.idempotency_key
                                || recorded.proposal.principal_ref
                                    != request.proposal.principal_ref)
                        {
                            if crate::outcome::covered_class(request.proposal.class)
                                && db
                                    .vertex(crate::outcome::entry_outcome_vid(&request.proposal))?
                                    .is_some()
                            {
                                return Ok(Err(crate::outcome::key_conflict()));
                            }
                            return Ok(Err(identity_conflict(identity, entry_ref.vid)));
                        }
                        if crate::outcome::covered_class(recorded.proposal.class)
                            && (recorded.approvals != request.approvals
                                || !crate::outcome::verify_atomic_recorded(db, &row, &recorded)?)
                        {
                            return Ok(Err(crate::outcome::key_conflict()));
                        }
                        recorded_or_conflict(
                            &row,
                            &recorded,
                            &request.proposal,
                            &seal_key,
                            identity,
                        )
                    }
                    None if crate::outcome::covered_class(request.proposal.class) => {
                        Ok(Err(crate::outcome::key_conflict()))
                    }
                    None => Err(KernelError::Corrupt(
                        "identity spent but no live row".into(),
                    )),
                }
            }
            Err(e) => Err(e.into()),
        }
    }
}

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
fn identity_conflict(identity: Identity, vid: VId) -> Refusal {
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
fn no_reversal_target(vid: VId) -> Refusal {
    Refusal::new(
        code::REVERSAL_TARGET,
        exit::REFUSAL,
        format!("no entry {:032x} in this book", vid.0),
        "plan §4.4",
        "fa entry show <vid> to find the entry to reverse",
    )
}

/// A resolution's hold is absent, or not wholly in a scoped token's scope.
fn no_resolution_target(vid: VId) -> Refusal {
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
fn no_settle_target(i: usize, vid: VId) -> Refusal {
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
fn reaches<V: asupersync::fs::Vfs + Clone>(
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
fn entry_is_reversed<V: asupersync::fs::Vfs + Clone>(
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
fn footprint_refusal<V: asupersync::fs::Vfs + Clone>(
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

fn not_implemented(class_name: &str) -> Refusal {
    let lands_with = match class_name {
        "settles on this entry class" | "re-application by reversing a reversal" => {
            "the full application-netting law (plan §5.7, §8.2)"
        }
        "leg.base_amount" | "base_totals" => "the FX law slice (fa-p7r)",
        "leg.dimension_set" => "the dimension registry slice (plan §4.3)",
        "Replacement" => "fa-omi (supersession beyond exact reversal)",
        "Closing" => "the incremental closing slice (plan §7.5)",
        "Revaluation" | "Elimination" => "Canon rules (plan §10)",
        _ => "a later slice",
    };
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        format!("`{class_name}` is registered but this slice does not enforce its semantics"),
        "plan §18.1 (a slice is a subset of the final abstraction, never a substitute)",
        format!(
            "use Original, Adjusting, Reversal, Pending, or Resolution(Posts|Voids) for now; `{class_name}` lands with {lands_with}"
        ),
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
    if crate::carrying::is_source_bound(proposal) || draft_application_reversal {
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
    let explicit: Vec<(fa_money::UnitId, i128)> = proposal
        .legs
        .iter()
        .map(|leg| (leg.amount.unit, leg.amount.mantissa))
        .collect();
    let admit_base = if planning {
        fa_policy::admit_base_for_plan
    } else {
        fa_policy::admit_base_for_post
    };
    if let Err(denial) = admit_base(
        capability,
        &fa_policy::Intent {
            principal,
            trunk: proposal.branch_id == Id128::TRUNK,
            op: fa_policy::Op::Post,
            book: book.book_id,
            legs: &explicit,
        },
    ) {
        return Ok(Err(policy::refusal(&denial)));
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
fn validate_post_coordinate(book: &BookContext, proposal: &EntryPayload) -> Result<(), Refusal> {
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
            "set branch_id to trunk; drafts and scenarios land with the branch slice",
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

/// Post one entry. Exactly one substrate transaction commits on success;
/// a refusal leaves the book unchanged.
pub async fn post<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
) -> Outcome<Posted> {
    post_admitted(db, ctx, book, req, Admission::Commit, None).await
}

/// The verified history a long-lived book carries between its own writes,
/// so each write checks only the commits since the last instead of the whole
/// book (fa-rcw1): the reconciliation history, and the register-capacity
/// summary. Each part is bound to one database's committed prefix by its
/// Chronicle marker and is only ever carried forward on that database;
/// where either cannot stand for the full check, the full check runs.
#[derive(Clone, Debug, Default)]
pub struct CarriedHistory {
    pub(crate) reconciliation: Option<crate::bank::ReconciliationHistory>,
    pub(crate) capacity: Option<crate::register_capacity::CapacityHistory>,
}

impl CarriedHistory {
    /// The reconciliation history verified at the last write, if any.
    #[must_use]
    pub fn reconciliation(&self) -> Option<&crate::bank::ReconciliationHistory> {
        self.reconciliation.as_ref()
    }

    /// The register-capacity summary at the last write, if any.
    #[must_use]
    pub fn capacity(&self) -> Option<&crate::register_capacity::CapacityHistory> {
        self.capacity.as_ref()
    }
}

/// [`post`] for the long-lived owner of `db`, which keeps `carried` between
/// its writes (fa-rcw1). `carried` must only ever travel with this `db`.
pub async fn post_carrying<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    carried: &mut CarriedHistory,
) -> Outcome<Posted> {
    post_admitted(db, ctx, book, req, Admission::Commit, Some(carried)).await
}

/// [`post`] under `admission`; only fa-journal makes the tokens other
/// than [`Admission::Commit`].
pub(crate) async fn post_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    admission: Admission,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<Posted> {
    let mut fresh = None;
    let (reconciliation, capacity) = match carried {
        Some(carried) => (&mut carried.reconciliation, Some(&mut carried.capacity)),
        None => (&mut fresh, None),
    };
    if let Err(refusal) = authorize_request(db, book, &req, admission)? {
        return Ok(Err(refusal));
    }
    // Reconciliation protection, like daily usage, derives from immutable
    // native history. Reopening a checkpoint must not hide a retired close.
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    match prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        admission,
        None,
        None,
        reconciliation,
        false,
    )? {
        Err(refusal) => Ok(Err(refusal)),
        Ok(PostPreparation::AlreadyRecorded(posted)) => Ok(Ok(posted)),
        Ok(PostPreparation::Ready(prepared)) => prepared.commit_in(db, ctx, None, capacity).await,
    }
}

/// The classes the posting pipeline admits (step 1b). Replacement is
/// admitted only by its private, atomic pair context, and the case-bound
/// PriorPeriodAdjustment, Revision and Restatement only as a restatement
/// case's entries in their case's own Post batch, or rehearsed in a
/// scenario's scratch replay (fa-75j4, fa-651f).
const POSTED_CLASSES: [EntryClass; 13] = [
    EntryClass::RECLASSIFICATION,
    EntryClass::PRIOR_PERIOD_ADJUSTMENT,
    EntryClass::REVISION,
    EntryClass::RESTATEMENT,
    EntryClass::ORIGINAL,
    EntryClass::ADJUSTING,
    EntryClass::REVERSAL,
    EntryClass::PENDING,
    EntryClass::RESOLUTION,
    EntryClass::MIGRATION,
    EntryClass::ALLOCATION,
    EntryClass::REVALUATION,
    EntryClass::CLOSING,
];

/// Run the production posting pipeline through staging, retaining its
/// witnesses at one prefix without publishing a commit. Another prepared
/// operation may commit before this one; the ordinary validator decides
/// whether the original witnesses still hold.
/// The caller must have loaded the retained history from sequence zero;
/// [`post`] performs that admission and hydration for ordinary callers.
pub fn prepare_post<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
) -> Outcome<PostPreparation> {
    prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        Admission::Commit,
        None,
        None,
        &mut None,
        false,
    )
}

/// Reproduce an authenticated portable plan with every ordinary posting law.
/// The verifier must still compare effects and retain the certificate in this
/// transaction before publication. No public request can construct its token.
pub(crate) fn prepare_verified_plan<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    verified: crate::plan::VerifiedPostPlan,
    reconciliation: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<PostPreparation> {
    prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        Admission::VerifiedPlan(verified),
        None,
        None,
        reconciliation,
        false,
    )
}

/// [`prepare_post`] for a dry run (plan §15.3): the same pipeline and
/// witnesses, admitted by [`fa_policy::admit_base_for_plan`], so an Agent
/// may rehearse a trunk post. The preparation is never published: its
/// caller aborts it, and [`PreparedPost::commit`] refuses it.
pub(crate) fn prepare_plan<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    carried: Option<&mut CarriedHistory>,
    stage_allocation_driver: bool,
) -> Outcome<PostPreparation> {
    let mut fresh = None;
    let (reconciliation, capacity) = match carried {
        Some(carried) => (&mut carried.reconciliation, Some(&mut carried.capacity)),
        None => (&mut fresh, None),
    };
    let prepared = prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        Admission::Plan,
        None,
        None,
        reconciliation,
        stage_allocation_driver,
    )?;
    if let Ok(PostPreparation::Ready(p)) = &prepared {
        let accounts = crate::register_capacity::accounts(
            std::iter::once(&p.entry.proposal)
                .chain(p.paired_reversal.iter().map(|m| &m.entry.proposal)),
        );
        let staged = p
            .paired_reversal
            .iter()
            .map(|m| m.entry_ref.vid)
            .chain(std::iter::once(p.entry_ref.vid));
        let admitted = match capacity {
            Some(history) => crate::register_capacity::admit_carried(
                &p.txn,
                db,
                ctx,
                book.book_id,
                &accounts,
                staged,
                history,
            )?,
            None => {
                crate::register_capacity::admit(&p.txn, db, ctx, book.book_id, &accounts, staged)?
            }
        };
        if let Err(refusal) = admitted {
            if let Ok(PostPreparation::Ready(p)) = prepared {
                p.abort();
            }
            return Ok(Err(refusal));
        }
    }
    Ok(prepared)
}

/// Private recurring preparation: every normal accounting law remains live.
pub(crate) fn prepare_recurring<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    token: crate::recurring::Executing,
) -> Outcome<PostPreparation> {
    prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        Admission::Recurring(token),
        None,
        None,
        &mut None,
        false,
    )
}

pub(crate) fn witness_recurring_executor<V: asupersync::fs::Vfs + Clone>(
    prepared: &PreparedPost,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    policy::capability_witness(&prepared.txn, db, book, capability)
}

/// [`prepare_post`] for one member of an atomic batch (plan §5.8): the same
/// pipeline, staged into the batch's transaction when one is `carried`, so
/// the member reads every earlier member's staged effects as witnesses of
/// the one commit. Any refusal or recorded outcome abandons the carried
/// transaction, so nothing of the batch is staged.
/// `reconciliation` is the batch's verified history at one basis (fa-rcw1).
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_member<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    admission: Admission,
    member: crate::batch::MemberPreparation,
    carried_tracker: Option<crate::batch::TemplateByteTracker>,
    reconciliation: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<PostPreparation> {
    if crate::asset_cost::has_basis(&req.proposal) && member.proofs.asset_charge.is_none() {
        if let Some(txn) = member.txn {
            txn.abort();
        }
        return Ok(Err(crate::asset_cost::unsupported_batch()));
    }
    if crate::disposal::has_basis(&req.proposal) && member.proofs.disposal.is_none() {
        if let Some(txn) = member.txn {
            txn.abort();
        }
        return Ok(Err(crate::disposal::unsupported_batch()));
    }
    if crate::revaluation::is_source_bound(&req.proposal) && member.proofs.revaluation.is_none() {
        if let Some(txn) = member.txn {
            txn.abort();
        }
        return Ok(Err(crate::revaluation::unsupported_batch()));
    }
    if crate::carrying::is_source_bound(&req.proposal) && member.proofs.carrying.is_none() {
        if let Some(txn) = member.txn {
            txn.abort();
        }
        return Ok(Err(crate::carrying::unsupported_batch()));
    }
    prepare_post_in(
        db,
        ctx,
        book,
        req,
        None,
        admission,
        Some(member),
        carried_tracker,
        reconciliation,
        false,
    )
}

/// An exact amount as the book renders it ("500.00 USD") for refusal text,
/// so a fix that names an amount can be pasted back; the raw mantissa only
/// when the unit is not registered.
fn shown(book: &BookContext, unit: fa_money::UnitId, mantissa: i128) -> String {
    fa_money::Amount::new(unit, mantissa)
        .try_render(&book.units)
        .unwrap_or_else(|_| mantissa.to_string())
}

/// The open posting leaves below a summary account, nearest by name first,
/// for a NOT_A_LEAF refusal's fix (plan §15.3 "errors that teach"). Read from
/// `CHILD_OF` edges at the head: a suggestion only, since the post that uses
/// one is admitted on its own. Nearest means most name words shared with the
/// summary, then code order; at most [`LEAF_SUGGESTIONS`] are named.
fn leaf_suggestions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    summary: &AccountRow,
    on: fa_time::DateDay,
) -> Result<Vec<String>, KernelError> {
    let words = |name: &str| -> BTreeSet<String> {
        name.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let near = words(&summary.name);
    let mut seen = BTreeSet::new();
    let mut pending = vec![summary.vid];
    let mut leaves: Vec<(usize, String)> = Vec::new();
    while let Some(vid) = pending.pop() {
        if !seen.insert(vid) {
            continue;
        }
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if !row.labels.contains(&label::ACCOUNT) || row.retired_at.is_some() {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        if !account.is_leaf {
            pending.extend(db.in_neighbours(vid, relation::CHILD_OF)?);
            continue;
        }
        if crate::chart::AccountEffectivity::decode_from_row(&row)?.is_effective_at(on) {
            let shared = words(&account.name).intersection(&near).count();
            leaves.push((shared, account.code));
        }
    }
    leaves.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    Ok(leaves
        .into_iter()
        .take(LEAF_SUGGESTIONS)
        .map(|(_, code)| code)
        .collect())
}

/// How many leaves a NOT_A_LEAF refusal names.
const LEAF_SUGGESTIONS: usize = 20;

/// Whether an account's unit policy admits `unit` (plan §4.3).
fn admits_unit(book: &BookContext, policy: UnitPolicy, unit: fa_money::UnitId) -> bool {
    match policy {
        UnitPolicy::Single(u) => u == unit,
        UnitPolicy::AnyCurrency => book
            .units
            .get(unit)
            .is_some_and(|u| matches!(u.kind, fa_money::UnitKind::Currency { .. })),
        UnitPolicy::AnyUnit => true,
    }
}

/// The open leaves whose unit policy admits `unit`, for a UNIT_POLICY
/// refusal: the refused account's type first, then most name words shared
/// with it, then code order; at most [`LEAF_SUGGESTIONS`]. Read from the
/// chart at the head (a suggestion; the post that uses one is admitted on
/// its own).
fn unit_account_suggestions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    refused: &AccountRow,
    unit: fa_money::UnitId,
    on: fa_time::DateDay,
) -> Result<Vec<String>, KernelError> {
    let words = |name: &str| -> BTreeSet<String> {
        name.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let near = words(&refused.name);
    let mut found: Vec<(bool, usize, String)> = Vec::new();
    for vid in db.in_neighbours(crate::rows::book_root(), relation::IN_BOOK)? {
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if !row.labels.contains(&label::ACCOUNT) || row.retired_at.is_some() {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        if !account.is_leaf
            || !admits_unit(book, account.unit_policy, unit)
            || !crate::chart::AccountEffectivity::decode_from_row(&row)?.is_effective_at(on)
        {
            continue;
        }
        let same_type = account.account_type == refused.account_type;
        let shared = words(&account.name).intersection(&near).count();
        found.push((same_type, shared, account.code));
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    Ok(found
        .into_iter()
        .take(LEAF_SUGGESTIONS)
        .map(|(_, _, code)| code)
        .collect())
}

/// A reconciled account's cutoff protects every later leg at or before that
/// date. The account endpoint is a real native absence witness: publishing a
/// new attestation's mandatory ATTESTS edge conflicts with a prepared posting.
/// The immutable claim remains protected even after its live balance drifts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconciliation_citations<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    effective_date: fa_time::DateDay,
    legs: &[fa_model::LegPayload],
    history: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<Vec<crate::bank::BankDecisionRef>> {
    let accounts = legs
        .iter()
        .map(|leg| ((leg.account_ref, leg.amount.unit), effective_date))
        .collect();
    reconciliation_citations_for_accounts(txn, db, ctx, book, capability, &accounts, history)
}

/// A migration activation can touch several dates. The earliest new effective
/// day on each account and currency is sufficient to judge every cutoff once.
pub(crate) fn reconciliation_citations_for_accounts<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    account_dates: &BTreeMap<(VId, fa_money::UnitId), fa_time::DateDay>,
    history: &mut Option<crate::bank::ReconciliationHistory>,
) -> Outcome<Vec<crate::bank::BankDecisionRef>> {
    if account_dates.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    let accounts: Vec<_> = account_dates
        .keys()
        .map(|(account, _)| *account)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let locks =
        match crate::bank::witness_reconciliation_locks(db, ctx, book, txn, &accounts, history)? {
            Ok(locks) => locks,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let mut citations = BTreeSet::new();
    for lock in locks {
        let Some(effective_date) = account_dates.get(&(lock.account, lock.unit)) else {
            // Multi-currency leaves may have independent statement closes;
            // another currency does not contribute to this exact cash fold.
            continue;
        };
        if *effective_date > lock.reconciled_through {
            continue;
        }
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "posting into an attested bank reconciliation",
        ) {
            let mut refusal = policy::refusal(&denial);
            refusal.message = format!(
                "{}; account {:032x} in unit {} is reconciled through {} by attestation {:032x}, and this entry is effective {}",
                refusal.message,
                lock.account.0,
                lock.unit.0,
                lock.reconciled_through.render(),
                lock.attestation.vid.0,
                effective_date.render(),
            );
            refusal.cite = "plan §9.4 (postings on or before an attested cash cutoff require reconcile; historical assertions remain immutable)".into();
            refusal.fix = "have an authorized reconciler review and post the backdated change; the new entry will retain a citation to the affected attestation and bank status will report its live drift".into();
            return Ok(Err(refusal));
        }
        citations.insert(lock.attestation);
    }
    Ok(Ok(citations.into_iter().collect()))
}

/// Retain every affected assertion in the same publication as its authorized
/// late change. These edges are evidence for the live reconciliation monitor,
/// not a mutable replacement for the assertion or a separately stored balance.
pub(crate) fn reconciliation_edges(
    entry: VId,
    citations: &[crate::bank::BankDecisionRef],
) -> Option<WriteBatch> {
    if citations.is_empty() {
        return None;
    }
    let mut batch = WriteBatch::new(relation::CITES);
    for citation in citations {
        batch.add_edge(
            edge_id(relation::CITES, entry, citation.vid),
            entry,
            citation.vid,
            vec![],
        );
    }
    Some(batch)
}

/// Ordinary and automatic postings share every account, unit and native
/// subledger law. Callers supply transaction point reads for publication;
/// retained Open retries supply the exact pre-transition prefix instead.
pub(crate) fn admit_accounts<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    class: EntryClass,
    effective_date: fa_time::DateDay,
    legs: &[fa_model::LegPayload],
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Outcome<Vec<AccountRow>> {
    let mut accounts: Vec<AccountRow> = Vec::with_capacity(legs.len());
    // Each registered dimension's requiring accounts, by one point read of
    // its Dimension vertex per entry (fa-ficc); none bind legs the law
    // dictates.
    let chooses = crate::dimension::preparer_chooses_legs(class);
    let required = if chooses {
        crate::dimension::required_dimensions(book, &mut read_vertex)?
    } else {
        std::collections::BTreeMap::new()
    };
    for (i, leg) in legs.iter().enumerate() {
        let Some(row) = read_vertex(leg.account_ref)? else {
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                format!("leg {i} names an account this book does not have"),
                "plan §4.3",
                "fa chart list --json to find the account, or fa chart import to add it",
            )
            .at("leg", i)));
        };
        // A caller-supplied vid that names some other vertex (an entry, a
        // period, a document) is the same lawful mistake as a missing one,
        // never a corrupt Account row (fa-l93 D9).
        if !row.labels.contains(&label::ACCOUNT) {
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                format!("leg {i} names a vertex that is not an account of this book"),
                "plan §4.3",
                "fa chart list --json to find the account, or fa chart import to add it",
            )
            .at("leg", i)));
        }
        let account = AccountRow::decode(&row)?;
        if !account.is_leaf {
            let leaves = leaf_suggestions(db, &account, effective_date)?;
            let fix = match leaves.first() {
                Some(nearest) => format!(
                    "post to a leaf under `{}`: `{nearest}` is the nearest by name (fa chart list --json lists them all)",
                    account.code
                ),
                None => format!(
                    "post to a leaf under `{}`; none is open on {} (fa chart list --json)",
                    account.code, effective_date
                ),
            };
            return Ok(Err(Refusal::new(
                code::NOT_A_LEAF,
                exit::REFUSAL,
                format!("leg {i} posts to `{}`, a summary account", account.code),
                "plan §4.3 (only leaves accept legs)",
                fix,
            )
            .at("leg", i)
            .at("account", account.code.clone())
            .because(Why::Law("FA-INV-01.leaf-only".to_string()))
            .or_field_change(format!("legs[{i}].account"), leaves)));
        }
        let effectivity = crate::chart::AccountEffectivity::decode_from_row(&row)?;
        if !effectivity.is_effective_at(effective_date) {
            return Ok(Err(Refusal::new(
                code::NOT_A_LEAF,
                exit::REFUSAL,
                format!(
                    "leg {i} posts to `{}` on {}, outside its effective interval [opened: {:?}, closed: {:?})",
                    account.code, effective_date, effectivity.opened, effectivity.closed
                ),
                "FA-INV-01.account-effective (plan §4.3, §5.6: every leg's account is open at the entry's effective date)",
                format!(
                    "choose an effective date within `{}`'s open interval or post to an open leaf account",
                    account.code
                ),
            )));
        }
        if book.units.get(leg.amount.unit).is_none() {
            return Ok(Err(Refusal::new(
                code::UNIT_UNREGISTERED,
                exit::REFUSAL,
                format!(
                    "leg {i}: unit id {} is not registered in this book",
                    leg.amount.unit.0
                ),
                "plan §4.4 (amounts are mantissas at a registered unit version's scale)",
                "post in a unit registered in registries/units.toml (fa book info --json reports units_registered)",
            )
            .at("leg", i)));
        }
        if !admits_unit(book, account.unit_policy, leg.amount.unit) {
            let unit_code = |u: fa_money::UnitId| {
                book.units
                    .get(u)
                    .map_or_else(|| u.0.to_string(), |unit| unit.code.clone())
            };
            let admits = match account.unit_policy {
                UnitPolicy::Single(u) => unit_code(u),
                UnitPolicy::AnyCurrency => "any currency".to_string(),
                UnitPolicy::AnyUnit => "any unit".to_string(),
            };
            // Changing one leg's unit would unbalance the entry; the
            // field that fixes it is the leg's account.
            let accounts =
                unit_account_suggestions(db, book, &account, leg.amount.unit, effective_date)?;
            return Ok(Err(Refusal::new(
                code::UNIT_POLICY,
                exit::REFUSAL,
                format!(
                    "leg {i}: account `{}` does not accept unit {}",
                    account.code,
                    unit_code(leg.amount.unit)
                ),
                "plan §4.3 unit_policy",
                format!(
                    "post in the account's unit ({admits}) or choose an account whose policy admits {}",
                    unit_code(leg.amount.unit)
                ),
            )
            .at("leg", i)
            .at("account", account.code.clone())
            .at("unit", unit_code(leg.amount.unit))
            .because(Why::Law("FA-INV-01.unit-policy".to_string()))
            .or_field_change(format!("legs[{i}].account"), accounts)));
        }
        if let Some(refusal) =
            crate::subledger::validate_leg_with(&mut read_vertex, book, &row, leg, i)?
        {
            return Ok(Err(refusal));
        }
        for (dim_id, dim_val_vid) in &leg.dimension_set {
            if *dim_id == fa_model::PARTY_DIMENSION {
                let valid_party_dim = read_vertex(*dim_val_vid)?.is_some_and(|drow| {
                    drow.labels.contains(&label::DIMENSION_VALUE)
                        && prop(&drow, property::DIMENSION_ID)
                            == Some(&CanonicalScalar::Int(i64::from(fa_model::PARTY_DIMENSION)))
                });
                if !valid_party_dim {
                    return Ok(Err(Refusal::new(
                        code::STRUCTURE,
                        exit::USAGE,
                        format!(
                            "leg {i} names party dimension value {:032x}, which does not exist in this book",
                            dim_val_vid.0
                        ),
                        "plan §4.1, §4.5 (Party dimension values are bound to created Party vertices)",
                        "create the Party first (`fa party add <party.json>`) or use party_value_vid(book_id, party_code)",
                    )));
                }
            }
        }
        // An applying leg carries its open item's values as dictated
        // (they must match the target's), so like a dictated class it is not
        // judged against windows or requirements; each value must exist.
        let chosen = chooses && leg.settles.is_empty();
        if let Some(refusal) = crate::dimension::admit_leg_dimensions(
            leg,
            i,
            effective_date,
            chosen,
            &mut read_vertex,
        )? {
            return Ok(Err(refusal));
        }
        if chosen
            && let Some(refusal) = crate::dimension::admit_required_dimensions(
                leg,
                i,
                &account.code,
                effective_date,
                &required,
            )
        {
            return Ok(Err(refusal));
        }
        if chosen
            && let Some(refusal) = crate::dimension::admit_dimension_constraints(
                book,
                leg,
                i,
                &account.code,
                &mut read_vertex,
            )?
        {
            return Ok(Err(refusal));
        }
        accounts.push(account);
    }
    Ok(Ok(accounts))
}

/// Prepare the actual class over an optional already-staged reversal.
/// The second member reads the first member's native transaction overlay,
/// including released applications and limit-cell moves. No rehearsal
/// transaction or substitute entry class participates in publication.
/// `reconciliation` carries the verified reconciliation history from an
/// earlier member of the same transaction; it is reused only at its basis.
#[allow(clippy::too_many_arguments)]
fn prepare_post_in<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: PostRequest,
    replacement_basis: Option<ReplacementBasis>,
    admission: Admission,
    member: Option<crate::batch::MemberPreparation>,
    carried_tracker: Option<crate::batch::TemplateByteTracker>,
    reconciliation: &mut Option<crate::bank::ReconciliationHistory>,
    preview_allocation_driver: bool,
) -> Outcome<PostPreparation> {
    let (carried, proofs) = match member {
        Some(member) => (member.txn, member.proofs),
        None => (None, crate::batch::AggregateProofs::default()),
    };
    let crate::batch::AggregateProofs {
        carrying: carrying_batch,
        carrying_reversal: carrying_reversal_draft,
        disposal: disposal_batch,
        asset_charge: asset_charge_batch,
        closing: closing_draft,
        case_closing,
        revaluation: revaluation_batch,
    } = proofs;
    let planning = matches!(admission, Admission::Plan | Admission::PlanDraft(_));
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let proposal = &req.proposal;
    let pair_proposal = replacement_basis
        .as_ref()
        .map(|basis| basis.proposal().clone());
    let pair_recorded_at = replacement_basis
        .as_ref()
        .and_then(ReplacementBasis::recorded_at);

    // 1. Structure and coordinate are decided before any storage observation.
    if let Err(refusal) = validate_post_coordinate(book, proposal) {
        return Ok(Err(refusal));
    }
    let class_name = proposal.class.name().unwrap_or("?");
    // 1a. Authorization precedes observation (doctrine 8, FA-INV-10): the
    //     capability is the acting principal's, an Agent profile never
    //     writes trunk, `post` is held, every explicit leg is within its
    //     unit's ceiling, and the scope caveats admit what the payload
    //     reaches (plan §14.2, [`policy::payload_reach`]): every leg's
    //     account inside the `accounts` subtrees, the periods its date and
    //     any `auto_reverse_on` resolve to (from the calendar alone) inside
    //     `periods`, both dates inside `effective`, no `known_at` pin (a
    //     write observes the head), the token's `branch` — decided by
    //     fa-policy from the payload alone, before anything is read,
    //     including the identity row. Only the `accounts` caveat's compile
    //     reads: after the base checks and 1a', and only the caveat's own
    //     subtrees. The targets it releases, applies to or undoes are judged
    //     in step 3'''.
    // 1a'. The capability is current at the admission point (plan §14.2):
    //      not expired at the head this single-writer handle observes, and
    //      not revoked there (one point read at the token's own revocation
    //      identity) — before the chart or anything else is read, so a
    //      token expired or revoked now learns nothing, not even which
    //      accounts its caveat covers. Nothing commits between here and the
    //      transaction, which witnesses the revocation again for FCW.
    let scope = match authorize_request(db, book, &req, admission)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // 1b. The supported subset.
    // A Replacement with a Replaces supersession is only admissible when paired
    // with its Reversal in one atomic batch (`post_replacement_pair`, FA-INV-08.replacement-paired).
    if proposal.class == EntryClass::REPLACEMENT && replacement_basis.is_none() {
        return Ok(Err(Refusal::new(
            code::REPLACEMENT_UNPAIRED,
            exit::REFUSAL,
            "a Replacement entry cannot be posted standalone without its paired Reversal in one batch",
            "plan §8.2, FA-INV-08.replacement-paired (a Replacement is paired with its reversal in one batch)",
            "post the correction as one pair: fa reverse <target vid> --reason <name> --replace-with <corrected entry intent> (library: post_replacement_pair)",
        )));
    }
    let is_reversal = proposal.class == EntryClass::REVERSAL;
    let is_replacement = proposal.class == EntryClass::REPLACEMENT;
    let is_reclass = proposal.class == EntryClass::RECLASSIFICATION;
    // Revision (`Revises`) and Restatement (`Restates`) share the delta
    // netting law (plan §8.2): one standing target stays in force, and the
    // net effect is the target plus the entry's delta legs.
    let delta_kind = match proposal.class {
        EntryClass::REVISION => Some(SupersessionKind::Revises),
        EntryClass::RESTATEMENT => Some(SupersessionKind::Restates),
        _ => None,
    };
    let is_delta = delta_kind.is_some();
    if !POSTED_CLASSES.contains(&proposal.class) && !is_replacement {
        return Ok(Err(not_implemented(class_name)));
    }
    // A case-bound class posts only as its case's derivation (plan §8.3),
    // and no other class claims a case (fa-75j4).
    let case_member = match crate::case::member_of(proposal, admission)? {
        Ok(member) => member,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // A case-bound class rehearsed in a scenario's scratch replay carries
    // no approvals: its case's approvals bind its entries at the case's
    // own Post.
    let scratch_closing =
        matches!(admission, Admission::ScratchScenario(_)) && proposal.class == EntryClass::CLOSING;
    let scratch_case = matches!(admission, Admission::ScratchScenario(_))
        && (crate::case::case_bound(proposal.class) || scratch_closing);
    if crate::asset_cost::has_basis(proposal) {
        if let Err(refusal) = crate::asset_cost::authorize(db, book, &req.capability)? {
            return Ok(Err(refusal));
        }
        if (carried.is_some() && asset_charge_batch.is_none())
            || replacement_basis.is_some()
            || !(matches!(
                admission,
                Admission::Commit | Admission::VerifiedPlan(_) | Admission::Plan
            ) || (matches!(
                admission,
                Admission::VerifiedBatch(_)
                    | Admission::PlanDraft(_)
                    | Admission::Promote(_)
                    | Admission::ScratchDraft(_)
            ) && asset_charge_batch.is_some()))
        {
            return Ok(Err(crate::asset_cost::unsupported_batch()));
        }
    }
    // A lot disposal observes the complete native population at its exact
    // prefix. A native batch may share that prefix only when its complete
    // member set proves that no member can alter another member's lot source.
    // Native drafts also revalidate the complete retained source population
    // at their current preparation prefix. Scenario relief belongs only to
    // its private scratch factory and carries that factory's bound context.
    if crate::disposal::has_basis(proposal) {
        // Only a private, already admitted draft path can substitute source
        // derivation for general Read. Its retained planner must explicitly
        // be confined to that same draft; direct plans, batches and scenarios
        // keep their existing whole-book source admission.
        if !admission.admits_confined_draft_sources(&req.capability)
            && let Err(refusal) = crate::disposal::authorize(db, book, &req.capability)?
        {
            return Ok(Err(refusal));
        }
        if (carried.is_some() && disposal_batch.is_none())
            || replacement_basis.is_some()
            || !(matches!(
                admission,
                Admission::Commit
                    | Admission::VerifiedPlan(_)
                    | Admission::Plan
                    | Admission::ScratchScenario(_)
            ) || (matches!(
                admission,
                Admission::VerifiedBatch(_)
                    | Admission::PlanDraft(_)
                    | Admission::Promote(_)
                    | Admission::ScratchDraft(_)
            ) && disposal_batch.is_some()))
        {
            return Ok(Err(crate::disposal::unsupported_batch()));
        }
    }
    // Closing is an intrinsic, source-bound computation, not a generic
    // balanced posting class. Current Read/Close and whole-book scope are
    // required before its aggregate or routing map can be observed.
    let closing = match crate::closing::admit(proposal) {
        Ok(basis) => basis,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if closing.is_some() {
        let authority = if case_member.is_some() || scratch_closing {
            crate::closing::authorize_case_preparation(db, book, &req.capability)?
        } else if closing_draft.is_some() {
            crate::closing::authorize_draft_preparation(db, book, &req.capability)?
        } else {
            crate::closing::authorize(db, book, &req.capability, true)?
        };
        if let Err(refusal) = authority {
            return Ok(Err(refusal));
        }
        if (carried.is_some() && case_closing.is_none())
            || (matches!(
                admission,
                Admission::Promote(_) | Admission::ScratchDraft(_)
            ) && closing_draft.is_none())
        {
            return Ok(Err(crate::closing::draft_scope_refusal()));
        }
    }
    // A present source basis requires whole-book observation authority before
    // reads. A missing basis is refused only after exact outcome recognition,
    // so legacy immutable Revaluation retries retain their recorded outcome.
    let revaluation = match crate::revaluation::admit(proposal) {
        Ok(basis) => basis,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if revaluation.is_some() {
        if let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)? {
            return Ok(Err(refusal));
        }
        if (carried.is_some() && revaluation_batch.is_none())
            || replacement_basis.is_some()
            || !(matches!(
                admission,
                Admission::Commit | Admission::VerifiedPlan(_) | Admission::Plan
            ) || (matches!(
                admission,
                Admission::VerifiedBatch(_)
                    | Admission::PlanDraft(_)
                    | Admission::Promote(_)
                    | Admission::ScratchDraft(_)
            ) && revaluation_batch.is_some()))
        {
            return Ok(Err(crate::revaluation::unsupported_batch()));
        }
    }
    if crate::carrying::is_source_bound(proposal) {
        // A private draft admission permits only the named-source derivation
        // already admitted under its original confined planner. Ordinary
        // plans and direct writes retain whole-book Read/Post admission.
        if !admission.admits_confined_draft_sources(&req.capability)
            && let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)?
        {
            return Ok(Err(refusal));
        }
        // Even the first promoted or rehearsed member, before a transaction
        // is carried, requires the complete batch's independent-source proof.
        // Both draft factories retain reviewed digests and the aggregate guard;
        // scratch rehearsal also verifies and preserves every source sequence.
        if ((carried.is_some()
            || matches!(
                admission,
                Admission::Promote(_) | Admission::ScratchDraft(_)
            ))
            && carrying_batch.is_none())
            || replacement_basis.is_some()
        {
            return Ok(Err(crate::carrying::unsupported_batch()));
        }
    }
    if proposal.class == EntryClass::REVERSAL && crate::carrying::has_allocated_basis(proposal) {
        if !admission.admits_confined_draft_sources(&req.capability)
            && let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)?
        {
            return Ok(Err(refusal));
        }
        if carried.is_some()
            || replacement_basis.is_some()
            || (matches!(
                admission,
                Admission::PlanDraft(_) | Admission::Promote(_) | Admission::ScratchDraft(_)
            ) && carrying_reversal_draft.is_none())
        {
            return Ok(Err(crate::carrying::unsupported_batch()));
        }
    }
    // Allocation is admitted only by recomputing its exact, evidence-bound
    // native legs. This also rejects its provenance on a different class.
    let allocation = match crate::allocation::admit(proposal) {
        Ok(basis) => basis,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let external_subledger = match crate::external_subledger::validate_summary(proposal) {
        Ok(basis) => basis,
        Err(refusal) => return Ok(Err(refusal)),
    };
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    // 1b'. Migration provenance (plan §8.6): a Migration entry names its run
    //      in its origin, and no other class carries migration provenance.
    let migration_run = match (&proposal.origin, proposal.class == EntryClass::MIGRATION) {
        (EntryOrigin::Migration { run_ref, .. }, true) => Some(*run_ref),
        (EntryOrigin::Migration { .. }, false) => {
            return Ok(Err(Refusal::new(
                code::MIGRATION_OUTSIDE_RUN,
                exit::REFUSAL,
                format!("a `{class_name}` entry carries migration provenance"),
                "plan §8.6 (migrated_from rides Migration entries only)",
                "post legacy history as a Migration entry inside an open run, or drop the Migration origin",
            )));
        }
        (_, true) => {
            return Ok(Err(Refusal::new(
                code::MIGRATION_OUTSIDE_RUN,
                exit::REFUSAL,
                "a Migration entry names no run: its origin is not Migration { run_ref, .. }",
                "plan §8.6, Appendix C (Migration: inside an open MigrationRun)",
                "set origin = Migration { run_ref: <the run's vid>, .. } and post into the run",
            )));
        }
        _ => None,
    };
    // Provenance and plan references are claims, not caller-selected labels.
    // The public path admits authored intents and the migration path checked
    // above. System entries are minted by their own internal constructors;
    // Canon and verified dry-run certificates have not shipped yet. Refuse
    // these fields before any storage observation other than the
    // capability's own currency and scope reads (1a'), including on retry.
    if req.plan_certificate.is_some() {
        return Ok(Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            "plan_certificate names an unverified dry-run certificate",
            "Appendix A Entry envelope; FA-INV-05; fa-we7",
            "omit plan_certificate until the plan-certificate verifier is available (fa-we7)",
        )));
    }
    let unsupported_origin = match &proposal.origin {
        // A rule-derived entry is admitted by re-running its rule inside the
        // transaction (step 5a'), never on its own word.
        EntryOrigin::Intent { .. } | EntryOrigin::Migration { .. } | EntryOrigin::Rule { .. } => {
            None
        }
        EntryOrigin::Sweep { .. } => Some((
            "Sweep",
            "run the kernel expiry sweep under a committed tick; only that sweep may mint Sweep provenance",
        )),
        EntryOrigin::Schedule { .. } if matches!(admission, Admission::Recurring(_)) => None,
        EntryOrigin::Schedule { .. } => Some((
            "Schedule",
            "register the scheduled effect and let the kernel scheduler mint it from its trigger",
        )),
        EntryOrigin::Control { .. } => Some((
            "Control",
            "use the typed control operation; public post cannot mint a control origin",
        )),
    };
    if let Some((origin, fix)) = unsupported_origin {
        return Ok(Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!("entry.origin.{origin} cannot be supplied through public post"),
            "Appendix A EntryOrigin; FA-INV-05 (registered origin)",
            fix,
        )));
    }
    // 1c. Two-phase shape (plan §5.4). `validate` already fixed the arity;
    //     `Expires` is the system's void at timeout — the expiry sweep mints
    //     it under a committed tick, so a caller never posts one.
    let timeout = match &proposal.pending {
        Some(Pending {
            timeout_ns: Some(t),
            ..
        }) if proposal.class == EntryClass::PENDING => Some(*t),
        _ => None,
    };
    let resolution: Option<(EntryRef, Disposition)> = match (&proposal.pending, class_name) {
        (
            Some(Pending {
                resolution_of: Some(target),
                disposition: Some(disposition),
                ..
            }),
            "Resolution",
        ) => Some((*target, disposition.clone())),
        (_, "Resolution") => {
            return Err(KernelError::Corrupt(
                "a validated Resolution without target or disposition".into(),
            ));
        }
        _ => None,
    };
    if matches!(resolution, Some((_, Disposition::Expires { .. }))) {
        return Ok(Err(Refusal::new(
            code::EXPIRES_BY_SWEEP,
            exit::USAGE,
            "a Resolution(Expires) is minted by the expiry sweep under a committed tick, never posted",
            "plan §5.4 (Expires is the system's void at timeout)",
            "release the hold now with Resolution(Voids), or let the expiry sweep expire it once a tick reaches its deadline",
        )));
    }
    // 1d'. Legal entities (plan §4.1, §5.2): a leg names its entity in its
    //      dimension_set; the book's declaration (its immutable genesis spec)
    //      decides — undeclared is refused, and in a multi-entity book every
    //      leg names one. Other dimensions wait for the dimension registry.
    let spec = crate::genesis::read_book_spec(db)?
        .ok_or_else(|| KernelError::Corrupt("no book spec on the root".into()))?;
    // Typed receipt/payment effects bind every leg and explain the complete
    // cash/application difference. Target capacity remains the transaction's
    // ordinary point-witnessed application law below.
    if let Err(refusal) = crate::application::admit(proposal, spec.base_unit) {
        return Ok(Err(refusal));
    }
    let leg_entities = match entity::leg_entities(&spec, &proposal.legs) {
        Ok(e) => e,
        Err(entity::LegEntityError::OtherDimension) => {
            if proposal.base_totals.is_some() {
                return Ok(Err(not_implemented("base_totals")));
            }
            if proposal.legs.iter().any(|l| l.base_amount.is_some()) {
                return Ok(Err(not_implemented("leg.base_amount")));
            }
            return Ok(Err(not_implemented("leg.dimension_set")));
        }
        Err(entity::LegEntityError::Refused(r)) => {
            if proposal.base_totals.is_some() {
                return Ok(Err(not_implemented("base_totals")));
            }
            if proposal.legs.iter().any(|l| l.base_amount.is_some()) {
                return Ok(Err(not_implemented("leg.base_amount")));
            }
            return Ok(Err(r));
        }
    };
    // The complete native intercompany declaration is judged before any
    // write; ordinary per-entity balance remains mandatory below.
    if let Err(refusal) = crate::intercompany::admit(proposal, spec.base_unit, &leg_entities) {
        return Ok(Err(refusal));
    }
    // 1d. FX valuations (plan §5.2, §6.4; fa-s3c): unregistered FX laws or
    //     unvalued claims are refused as not implemented; registered FX laws
    //     are checked structurally and per-entity here and recomputed against
    //     witnessed Rate documents inside the posting transaction.
    let fx_claim = match crate::fx::admit_structure(proposal, &spec, &leg_entities, &book.units) {
        Ok(claim) => claim,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // 1e. Application structure (plan §5.7), decided from the payload alone:
    //     only a posting entry applies (a Reversal's undo is derived; a hold
    //     reserves), every settlement is positive in the leg's unit, a leg
    //     names each target leg once, and the applications fit the leg.
    for (i, leg) in proposal.legs.iter().enumerate() {
        if leg.settles.is_empty() {
            continue;
        }
        match proposal.class {
            EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REPLACEMENT => {}
            // The reservation carries no applications. A Posts resolution
            // declares applications on its actual posted sub-vector; steps
            // 7a/7b judge both capacities before either effect is staged.
            EntryClass::RESOLUTION
                if matches!(&resolution, Some((_, Disposition::Posts { .. }))) => {}
            EntryClass::REVERSAL => {
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!("leg {i}: a Reversal carries no settles"),
                    "plan §5.7 (application undo is derived from the reversed target, never re-entered)",
                    "remove `settles`; reversing an applying entry undoes its applications",
                )));
            }
            // Legacy applications inside a run are the interim posture's
            // gap (ruling 3733 C2, plan §8.6, Appendix H): until substrate
            // branches, a chunk is imported net of them.
            EntryClass::MIGRATION => {
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!("leg {i}: a Migration chunk carries no settles"),
                    "plan §8.6, Appendix H (legacy applications inside a MigrationRun: interim posture), ruling 3733",
                    "import the legacy open item net of its legacy applications",
                )));
            }
            // A hold, or a resolution that does not post, applies nothing:
            // applications ride the entry that posts.
            EntryClass::PENDING | EntryClass::RESOLUTION => {
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "leg {i}: a hold or a void carries no settles; only the entry that posts applies amounts"
                    ),
                    "plan §5.4, §5.7 (a reservation posts nothing until it is resolved; applications ride the posted sub-vector)",
                    "remove `settles` from the hold; declare them on the resolution that posts it (fa post-reserve), or on the later receipt or payment",
                )));
            }
            _ => return Ok(Err(not_implemented("settles on this entry class"))),
        }
        let mut sum: i128 = 0;
        let mut named: BTreeSet<(VId, u16)> = BTreeSet::new();
        for (j, s) in leg.settles.iter().enumerate() {
            if s.amount.mantissa <= 0 || s.amount.unit != leg.amount.unit {
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "leg {i} settles[{j}]: a settlement is a positive amount in the leg's unit"
                    ),
                    "plan §5.7",
                    "state the applied amount in the leg's unit; a different unit is an FX conversion under a law",
                )));
            }
            if !named.insert((s.target.vid, s.ordinal)) {
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!("leg {i} settles[{j}]: the same target leg is named twice"),
                    "plan §5.7",
                    "merge the two settlements into one amount",
                )));
            }
            sum = match sum.checked_add(s.amount.mantissa) {
                Some(v) => v,
                None => {
                    return Ok(Err(Refusal::new(
                        code::SETTLE_SHAPE,
                        exit::REFUSAL,
                        format!("leg {i}: the settlements overflow"),
                        "plan §6.1 (checked arithmetic)",
                        "apply amounts that sum within the leg",
                    )));
                }
            };
        }
        if sum > leg.amount.mantissa {
            return Ok(Err(Refusal::new(
                code::SETTLE_SHAPE,
                exit::REFUSAL,
                format!(
                    "leg {i} applies {} but carries only {}",
                    shown(book, leg.amount.unit, sum),
                    shown(book, leg.amount.unit, leg.amount.mantissa)
                ),
                "plan §5.7 (a leg applies at most itself)",
                "reduce the settlements to the leg's amount",
            )));
        }
    }
    // 1f. A scheduled reversal (plan §7.6, §7.7): an Adjusting entry's
    //     `fa:auto-reverse:v1` request, judged from the payload and the
    //     book's declared time_zone_policy (its immutable genesis spec).
    let scheduled = match schedule::admit_request(db, book, proposal)? {
        Ok(s) => s,
        Err(r) => return Ok(Err(r)),
    };
    // 1g. An out-of-period correction (plan §8.2): an Adjusting entry's
    //     `fa:prior-period-error:v1` names an earlier period of the calendar.
    if let Err(r) = crate::engagement::admit_prior_period_error(book, proposal) {
        return Ok(Err(r));
    }
    let is_release = matches!(resolution, Some((_, Disposition::Voids)));
    let reversal_target = if is_reversal {
        match proposal.supersession.as_slice() {
            [s] if s.kind == SupersessionKind::Reverses => Some(s.target),
            _ => {
                return Ok(Err(Refusal::new(
                    code::REVERSAL_TARGET,
                    exit::REFUSAL,
                    "a Reversal names exactly one target with kind Reverses in `supersession`",
                    "plan §4.4 (a reversal is a side swap of one entry)",
                    "set supersession = [{ target: <EntryRef of the original>, kind: Reverses }]",
                )));
            }
        }
    } else {
        if !is_replacement && !is_reclass && !is_delta && !proposal.supersession.is_empty() {
            return Ok(Err(not_implemented("supersession on a non-Reversal class")));
        }
        None
    };
    let reclass_target = if is_reclass {
        match proposal.supersession.as_slice() {
            [s] if s.kind == SupersessionKind::Reclassifies => Some(s.target),
            _ => {
                return Ok(Err(reclassification_shape(
                    "a Reclassification names exactly one target with kind Reclassifies in `supersession`",
                )));
            }
        }
    } else {
        None
    };
    let revision_target = if let Some(kind) = delta_kind {
        match proposal.supersession.as_slice() {
            [s] if s.kind == kind => Some(s.target),
            _ => {
                return Ok(Err(delta_shape(
                    proposal.class,
                    format!(
                        "a {class_name} names exactly one target with kind {kind:?} in `supersession`"
                    ),
                )));
            }
        }
    } else {
        None
    };
    let replacement_target = if is_replacement {
        let Some(reversal) = &pair_proposal else {
            return Err(KernelError::Corrupt(
                "replacement preparation lacks its paired reversal".into(),
            ));
        };
        match (
            reversal.supersession.as_slice(),
            proposal.supersession.as_slice(),
        ) {
            ([rev], [rep])
                if reversal.class == EntryClass::REVERSAL
                    && rev.kind == SupersessionKind::Reverses
                    && rep.kind == SupersessionKind::Replaces
                    && rev.target == rep.target
                    && reversal.book_id == proposal.book_id
                    && reversal.branch_id == proposal.branch_id =>
            {
                Some(rep.target)
            }
            _ => return Ok(Err(replacement_shape())),
        }
    } else {
        None
    };

    // 2. Balance law per unit (FA-INV-01). The suggested residual is text.
    //    Amounts are rendered at the unit's registered scale ("0.01 USD"), so
    //    the fix names an amount the caller can post as written. Statistical
    //    quantity units (`allows_single_sided`) on posting classes that admit
    //    single-sided statistical legs are deferred to Step 6 once account
    //    types are loaded.
    let allows_single_sided_class = matches!(
        proposal.class,
        EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL | EntryClass::MIGRATION
    );
    let is_deferred_single_sided_unit = |unit: fa_money::UnitId| {
        allows_single_sided_class
            && book
                .units
                .get(unit)
                .is_some_and(fa_money::Unit::allows_single_sided)
    };
    for t in &proposal.unit_totals {
        let unit = fa_money::UnitId(t.unit_id);
        if is_deferred_single_sided_unit(unit) {
            continue;
        }
        if t.debits != t.credits {
            let (side, gap) = if t.debits > t.credits {
                ("credit", t.debits.checked_sub(t.credits))
            } else {
                ("debit", t.credits.checked_sub(t.debits))
            };
            let gap = gap.ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "unit {} totals outside the validated domain",
                    t.unit_id
                ))
            })?;
            let show = |m: i128| {
                if book.units.get(unit).is_some() {
                    fa_money::Amount::new(unit, m).render(&book.units)
                } else {
                    format!("{m} (mantissa of unregistered unit {})", t.unit_id)
                }
            };
            return Ok(Err(Refusal::new(
                code::UNBALANCED,
                exit::REFUSAL,
                format!(
                    "debits {} ≠ credits {} (difference {})",
                    show(t.debits),
                    show(t.credits),
                    show(gap)
                ),
                "FA-INV-01 per-unit balance law",
                format!(
                    "add a {side} leg of {} to the account that explains it; the kernel never invents one",
                    show(gap)
                ),
            )
            .at(
                "unit",
                book.units
                    .get(unit)
                    .map_or_else(|| format!("unit {}", t.unit_id), |u| u.code.clone()),
            )
            .at("debits", show(t.debits))
            .at("credits", show(t.credits))
            .at("short_side", side)
            .at("gap", show(gap))
            .because(Why::Law("FA-INV-01.per-unit".to_string()))));
        }
    }
    // 2'. Per legal entity (FA-INV-01 `per-entity`): the same law per
    //     (unit, legal_entity); a cross-entity imbalance is never closed by
    //     an invented leg.
    {
        let mut immediate_legs = Vec::with_capacity(proposal.legs.len());
        let mut immediate_entities = Vec::with_capacity(leg_entities.len());
        for (leg, entity) in proposal.legs.iter().zip(leg_entities.iter().cloned()) {
            if !is_deferred_single_sided_unit(leg.amount.unit) {
                immediate_legs.push(leg.clone());
                immediate_entities.push(entity);
            }
        }
        if let Some(r) =
            entity::per_entity_refusal(&immediate_legs, &immediate_entities, &book.units)?
        {
            return Ok(Err(r));
        }
    }

    // 3. Resolve the effective date to exactly one period (plan §7.3). A
    //    date outside every fiscal year the calendar defines (a custom
    //    calendar's undeclared year) is the caller's, refused like any other
    //    unresolvable date, and a period of another calendar never resolves.
    if let Some(named) = proposal
        .effective_period
        .as_ref()
        .filter(|p| p.calendar != book.calendar.id)
    {
        return Ok(Err(Refusal::new(
            code::PERIOD_RESOLVE,
            exit::REFUSAL,
            format!(
                "effective_period names calendar `{}`; this book's calendar is `{}`",
                named.calendar, book.calendar.id
            ),
            "plan §7.3 (effective_period discriminator)",
            "name a period of this book's calendar; `fa calendar show --json` describes it",
        )
        .at("effective_period", named.code.clone())));
    }
    let periods = match book
        .calendar
        .fiscal_year_of(proposal.effective_date)
        .and_then(|fy| book.calendar.periods_for_year(fy))
    {
        Ok(periods) => periods,
        Err(e) => {
            return Ok(Err(Refusal::new(
                code::PERIOD_RESOLVE,
                exit::REFUSAL,
                format!(
                    "effective date {} is outside every fiscal year calendar `{}` defines: {e}",
                    proposal.effective_date.render(),
                    book.calendar.id
                ),
                "plan §7.2 (a fiscal calendar generates the periods of the years it defines)",
                "post inside a fiscal year the calendar defines; `fa calendar show --json` describes it",
            )
            .at("effective_date", proposal.effective_date.render())));
        }
    };
    let period = match resolve_period(
        &periods,
        proposal.effective_date,
        proposal.effective_period.as_ref().map(|p| p.code.as_str()),
    ) {
        Ok(p) => p.clone(),
        Err(e) => {
            return Ok(Err(Refusal::new(
                code::PERIOD_RESOLVE,
                exit::REFUSAL,
                format!(
                    "effective date {} does not resolve to one period: {e:?}",
                    proposal.effective_date.render()
                ),
                "plan §7.3 (effective_period discriminator)",
                "name the period with effective_period when the date is shared with an adjustment, opening, or closing period",
            )
            .at("effective_date", proposal.effective_date.render())));
        }
    };

    // 3''. A Migration chunk names its period (plan §8.6): its run's Opening
    //      period, a declared Historical period, or (FullDetail) a
    //      pre-opening special period between them. Which of those the
    //      named period is, the run (4') and the period row (5) decide.
    if migration_run.is_some() && proposal.effective_period.is_none() {
        return Ok(Err(Refusal::new(
            code::MIGRATION_OUTSIDE_RUN,
            exit::REFUSAL,
            format!(
                "a Migration entry must name its period with effective_period; it resolves to `{}`, a {:?} period",
                period.code, period.kind
            ),
            "plan §8.6, Appendix C (Migration: Opening and Historical periods only)",
            format!(
                "name FY{}-OPEN (dated on the run's opening date) or one of the run's declared Historical periods in effective_period",
                period.fiscal_year
            ),
        )));
    }

    // (The capability was found current at the admission point in 1a'.)

    // From here every read is a witness of this transaction.
    let had_carried = carried.is_some();
    let txn_cx = ctx.txn();
    let (mut txn, paired_reversal, mut template_tracker) = match (replacement_basis, carried) {
        // A replacement pair is its own two-member transaction; a batch
        // never carries one (Replacement is not a batchable class).
        (Some(ReplacementBasis::Staged(_)), Some(_)) => {
            return Err(KernelError::Corrupt(
                "a staged replacement pair never joins a batch transaction".into(),
            ));
        }
        (Some(ReplacementBasis::Staged(prepared)), None) => {
            if let Some(refusal) = prepared.compound_carrying_refusal() {
                prepared.abort();
                return Ok(Err(refusal));
            }
            let PreparedPost {
                txn,
                request,
                entry,
                entry_ref,
                period,
                effects_digest,
                template_tracker,
                ..
            } = *prepared;
            (
                txn,
                Some(PairMember {
                    capability: request.capability,
                    entry,
                    entry_ref,
                    period,
                    effects_digest,
                }),
                template_tracker,
            )
        }
        (_, Some(txn)) => (txn, None, carried_tracker.unwrap_or_default()),
        (Some(ReplacementBasis::Recorded { .. }) | None, None) => (
            db.begin(&txn_cx)?,
            None,
            carried_tracker.unwrap_or_default(),
        ),
    };
    // The capability is not revoked (plan §14.2): the first read, so a
    // revoked token learns nothing about the book, not even a recorded outcome.
    if let Err(r) = policy::capability_authority_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Admission::Recurring(token) = admission
        && let Err(refusal) = crate::recurring::witness(&txn, db, book, &req, token)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    // 3'''. A scoped token's footprint beyond the payload (plan §14.2,
    //       CobaltGull 3570): every target the commit releases, applies to
    //       or undoes lies wholly inside the scope, or the refusal is that
    //       path's "no entry" envelope — read here, before the identity row.
    if req.capability.is_scoped()
        && let Some(r) = footprint_refusal(
            &txn,
            db,
            book,
            &req,
            scope.as_ref(),
            reversal_target
                .or(replacement_target)
                .or(reclass_target)
                .or(revision_target),
            resolution.as_ref(),
        )?
    {
        txn.abort();
        return Ok(Err(r));
    }

    // 4. Identity (plan §4.9, FA-INV-09): derived from the key, from the
    //    reversed target, or from the resolved pending entry; an existing row
    //    is the recorded outcome or a conflict.
    let (mut evid, identity) = match (reversal_target, replacement_target, &resolution) {
        (Some(t), _, _) => (reversal_vid(t.vid), Identity::Reversal),
        (None, Some(t), _) => (replacement_vid(t.vid), Identity::Replacement),
        (None, None, Some((t, _))) => (resolution_vid(t.vid), Identity::Resolution),
        // A chunk's identity includes its run (plan §8.6): a retry run
        // reuses an abandoned run's keys.
        (None, None, None) => match migration_run {
            Some(run) => (
                migration_entry_vid(book.book_id, run, &proposal.idempotency_key),
                Identity::Key,
            ),
            None => (
                entry_vid(
                    book.book_id,
                    &proposal.principal_ref.0.to_le_bytes(),
                    &proposal.idempotency_key,
                ),
                Identity::Key,
            ),
        },
    };
    if let Admission::Recurring(token) = admission {
        evid = match crate::recurring::admission(proposal, Some(token)) {
            Ok(Some(vid)) => vid,
            Ok(None) => {
                return Err(KernelError::Corrupt(
                    "recurring admission lost its identity".into(),
                ));
            }
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        };
    }
    // Earlier legitimate pairs used the caller's key for their Replacement.
    // Preserve exact retries of that immutable history only when the
    // reversal is already recorded and the canonical identity is absent.
    // A missing legacy member below refuses; this path never creates one.
    let legacy_replacement = is_replacement
        && pair_recorded_at.is_some()
        && txn.vertex_has_label(db, evid, label::ENTRY)?.is_none();
    if legacy_replacement {
        evid = entry_vid(
            book.book_id,
            &proposal.principal_ref.0.to_le_bytes(),
            &proposal.idempotency_key,
        );
    }
    // A scoped token never loads or compares a recorded entry outside its
    // scope (WhiteCreek 3571/3582): existence and membership come from
    // metadata first; a taken identity it does not reach conflicts — no
    // payload read, no digest or plaintext comparison, no recorded outcome.
    if req.capability.is_scoped()
        && txn.vertex_has_label(db, evid, label::ENTRY)?.is_some()
        && !reaches(&txn, db, book, &req, scope.as_ref(), evid)?
    {
        txn.abort();
        return Ok(Err(identity_conflict(identity, evid)));
    }
    // The target-derived Entry identity and the caller's common key are
    // independent laws. Check the common point before accepting an old
    // target outcome. Its VID-only mirror refuses a cross-target or batch
    // collision before loading any request bytes outside this footprint.
    let claimed = match crate::outcome::witness_key(&txn, db, proposal, evid)? {
        Ok(claimed) => claimed,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if txn.vertex_has_label(db, evid, label::ENTRY)?.is_some()
        && let Some(row) = txn.vertex(db, evid)?
    {
        let checked = checked_entry_staged(&txn, db, &row);
        txn.abort();
        let (recorded, _) = checked?;
        // A distinct request cannot claim a target's one reversal or resolution,
        // including one staged earlier in this same atomic batch. Its outcome
        // claim is not committed yet, so checking only committed provenance
        // would obscure the target conflict as an unrelated key failure.
        if matches!(identity, Identity::Reversal | Identity::Resolution)
            && (recorded.proposal.idempotency_key != proposal.idempotency_key
                || recorded.proposal.principal_ref != proposal.principal_ref)
        {
            return Ok(Err(identity_conflict(identity, evid)));
        }
        if crate::outcome::covered_class(recorded.proposal.class)
            && (recorded.approvals != req.approvals
                || !crate::outcome::verify_recorded(db, &ctx.query(), book, &row, &recorded)?)
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        if is_replacement && pair_recorded_at != Some(row.created_at) {
            return Ok(Err(identity_conflict(identity, evid)));
        }
        if is_replacement
            && (recorded.approvals != req.approvals
                || recorded.plan_certificate != req.plan_certificate)
        {
            return Ok(Err(identity_conflict(identity, evid)));
        }
        return Ok(
            recorded_or_conflict(&row, &recorded, proposal, &book.seal_key, identity)?
                .map(PostPreparation::AlreadyRecorded),
        );
    }
    if claimed {
        txn.abort();
        return Ok(Err(crate::outcome::key_conflict()));
    }
    if is_replacement && pair_recorded_at.is_some() {
        txn.abort();
        return Ok(Err(identity_conflict(Identity::Replacement, evid)));
    }
    if let Err(refusal) = crate::outcome::require_fresh_key(&txn, db, book, proposal, evid)? {
        txn.abort();
        return Ok(Err(refusal));
    }

    // Recognize exact historical retries before claiming the pair keys.
    if let Err(refusal) =
        crate::intercompany::witness_fresh(&txn, db, proposal, req.capability.is_scoped())?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // Historical outcomes remain immutable, but a fresh FX claim must have
    // an executable native law. A registered name and balanced amounts alone
    // cannot admit caller-typed translation or remeasurement adjustments.
    if let Some(claim) = &fx_claim
        && let Err(refusal) = crate::fx::admit_fresh_claim(proposal, claim)
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    let external_review = if let Some(basis) = &external_subledger {
        match crate::external_subledger::witness(&txn, db, book, basis)? {
            Ok(review) => Some(review),
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        }
    } else {
        None
    };

    // Outcome recognition remains first. A new close must reproduce its
    // original reviewed source and the current complete nominal population.
    // PreparedPost::commit additionally guards the entire preparation
    // frontier, including zero-result and newly appended contributions.
    if let Some(basis) = &closing
        && let Err(refusal) = crate::closing::validate_post(
            &txn,
            db,
            ctx,
            book,
            proposal,
            basis,
            case_member.is_some() || scratch_closing,
        )?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if crate::revaluation::is_source_bound(proposal) {
        let Some(basis) = &revaluation else {
            txn.abort();
            return Ok(Err(crate::revaluation::missing_basis()));
        };
        if let Err(refusal) =
            crate::revaluation::validate_post(&txn, db, ctx, book, proposal, basis)?
        {
            txn.abort();
            return Ok(Err(refusal));
        }
    }
    // A foreign-currency application records its functional relief under
    // the carrying law (plan §5.7). A quantity unit (shares, a commodity,
    // time) relieves its lots by their lot law while the value moves on the
    // base-currency cost leg, so its application is not a foreign one.
    let foreign_currency = |unit: fa_money::UnitId| {
        unit != spec.base_unit
            && book
                .units
                .get(unit)
                .is_none_or(|u| matches!(u.kind, fa_money::UnitKind::Currency { .. }))
    };
    if proposal.class != EntryClass::REVERSAL
        && proposal
            .legs
            .iter()
            .any(|leg| foreign_currency(leg.amount.unit) && !leg.settles.is_empty())
        && !crate::carrying::is_source_bound(proposal)
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::SETTLE_SHAPE,
            exit::REFUSAL,
            "foreign applications require the journal-derived RemainingCarryingValue settlement law",
            "plan §5.7 (native and functional application relief are recorded together)",
            "prepare a SettlementCarryingBasis application from its retained foreign open item and Settlement Rate document",
        )));
    }
    if let Err(refusal) = crate::carrying::validate_staged_post(
        db,
        ctx,
        book,
        proposal,
        &txn,
        carrying_batch.is_some_and(crate::batch::IndependentCarryingBatch::admits_fresh_sources),
    )? {
        txn.abort();
        if admission.admits_confined_draft_sources(&req.capability)
            && crate::carrying::is_source_bound(proposal)
        {
            // A supplied proposal may intentionally understate its relief.
            // Keep the validation law, but do not disclose its rejected
            // source-derived amount through a diagnostic instead of an effect.
            return Ok(Err(Refusal::new(
                refusal.code,
                refusal.exit,
                "the proposed foreign settlement does not reproduce its admitted source effects",
                "plan §15.2 (source-derived effects require admission before disclosure); fa-txgy.7",
                "prepare the settlement from its named sources with a capability that admits every generated effect",
            )));
        }
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::disposal::validate_post(&txn, db, ctx, book, proposal, admission)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(refusal) =
        crate::asset_cost::validate_post(&txn, db, ctx, book, proposal, &req.capability)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // A fresh correction names a registered reason. Outcome recognition
    // stays first: an identical retry never rewrites or reinterprets an old
    // immutable entry, including a reversal recorded before this law.
    if is_reversal || is_replacement || is_reclass || is_delta {
        let reasons = fa_registry::reason_codes::ReasonCodes::embedded()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?;
        let reason = proposal.supersession[0].reason_code;
        // ScheduledAccrualReversal names the kernel's own scheduled effect,
        // which the scheduler mints without this path; a manual reversal
        // citing it would impersonate one (fa-cvg), so it is not a reason a
        // principal may give here.
        let registered = reasons
            .get("supersession", reason)
            .filter(|_| reason != fa_registry::reason_codes::SCHEDULED_ACCRUAL_REVERSAL);
        let described = registered.is_none_or(|row| {
            row.name != "Other"
                || proposal
                    .description
                    .open(&book.seal_key, 1024)
                    .is_ok_and(|text| !text.trim().is_empty())
        });
        if registered.is_none() || !described {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::SUPERSESSION_REASON,
                exit::REFUSAL,
                if reason == fa_registry::reason_codes::SCHEDULED_ACCRUAL_REVERSAL {
                    format!(
                        "supersession reason {reason} (ScheduledAccrualReversal) is reserved for the kernel's scheduled reversal; a manual reversal gives its own reason"
                    )
                } else if registered.is_none() {
                    format!("supersession reason {reason} is not registered (zero is not a reason)")
                } else {
                    "supersession reason Other requires a nonempty description sealed for this book"
                        .into()
                },
                "plan §8.2, reason_codes.toml scope supersession",
                format!(
                    "choose a registered reason: {}; for Other, supply --description with the particulars",
                    reasons.listing("supersession")
                ),
            )));
        }
    }

    if let Some(target) = replacement_target {
        let Some(row) = txn.vertex(db, target.vid)? else {
            txn.abort();
            return Ok(Err(no_reversal_target(target.vid)));
        };
        if !row.labels.contains(&label::ENTRY) {
            txn.abort();
            return Ok(Err(replacement_shape()));
        }
        let (original, _) = checked_entry(db, &row)?;
        if original.entry_digest != target.entry_digest {
            txn.abort();
            return Ok(Err(replacement_shape()));
        }
        let reversal = pair_proposal
            .as_ref()
            .ok_or_else(|| KernelError::Corrupt("replacement lost its paired reversal".into()))?;
        if let Err(error) =
            fa_palimpsest::validate_replacement_pair(&original.proposal, target, reversal, proposal)
        {
            txn.abort();
            let mut refusal = replacement_shape();
            refusal.message = error.to_string();
            return Ok(Err(refusal));
        }
    }

    // 3''. A Reclassification (plan §8.2, `Reclassifies`; fa-xvba): its target
    //      is a live committed entry of this book read with its digest, its
    //      earlier reclassifications are read through the target's SUPERSEDES
    //      in-edges (an adjacency witness, so a concurrent one conflicts at
    //      commit), and it moves no more out of any target leg than they left.
    if let Some(target) = reclass_target
        && let Err(refusal) =
            reclassification_admissible(&txn, db, book, spec.base_unit, target, proposal)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // 3''''. A Revision or Restatement (plan §8.2, `Revises` / `Restates`;
    //        fa-75j4, fa-651f): its target is a standing committed posting
    //        of this book read with its digest. The net effect is the
    //        target plus the entry's delta legs, so no amount bounds them;
    //        its case decides the period it posts in.
    if let Some(target) = revision_target
        && let Err(refusal) = revision_admissible(&txn, db, book, target, proposal)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // 4'. The run (plan §8.6): its state is a point witness, so a Finalize
    //     or Abandon that commits first makes this chunk a first-committer-wins
    //     conflict. An Opening-period chunk is dated on the run's opening
    //     date; any other chunk lands in a Historical period its run
    //     declares.
    if let Some(run_vid) = migration_run {
        let run = match migration::witness_open(&txn, db, run_vid)? {
            Ok(run) => run,
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        };
        if let Err(refusal) = migration::witness_source_member(&txn, db, book, &run, proposal)? {
            txn.abort();
            return Ok(Err(refusal));
        }
        // The run's own Opening period holds the opening chunks; a Normal
        // code must be declared; any other special period is FullDetail
        // detail inside the declared run of periods (a pre-opening Opening,
        // Adjustment or Closing period, ruling 3685).
        let own_opening =
            period.kind == fa_time::PeriodKind::Opening && period.start == run.body.opening_date;
        let admitted = if own_opening {
            true
        } else if period.kind == fa_time::PeriodKind::Normal {
            run.body.declares(&period.code)
        } else {
            run.body.mode == crate::migration::RunMode::FullDetail
                && migration::within_declared(&txn, db, book, &run.body, &period)?
        };
        if !admitted {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::MIGRATION_OUTSIDE_RUN,
                exit::REFUSAL,
                format!(
                    "run `{}` ({:?}) declares no period `{}`",
                    run.body.run_key, run.body.mode, period.code
                ),
                "plan §8.6 (imported detail only in the run's declared Historical periods, and for FullDetail the special periods between them)",
                "post into the run's Opening period, or into a period its body declares",
            )));
        }
        if own_opening
            && run.body.mode == crate::migration::RunMode::FullDetail
            && run.body.sole_opening_source
        {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::MIGRATION_OUTSIDE_RUN,
                exit::REFUSAL,
                format!(
                    "run `{}` is the sole source of its opening balances: it holds no Opening chunk",
                    run.body.run_key
                ),
                "plan §8.6 (FullDetail sole_opening_source: no opening-balance entry), ruling 3675",
                "post the legacy detail into its Historical periods; the detail is the opening balances",
            )));
        }
        if own_opening && proposal.effective_date != run.body.opening_date {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::MIGRATION_OUTSIDE_RUN,
                exit::REFUSAL,
                format!(
                    "the chunk is dated {} but run `{}` opens on {}",
                    proposal.effective_date.render(),
                    run.body.run_key,
                    run.body.opening_date.render()
                ),
                "plan §8.6 (opening balances are effective on the opening date)",
                format!(
                    "date the chunk {} (the run's opening date)",
                    run.body.opening_date.render()
                ),
            )));
        }
    }

    // 5. Period law (Appendix C) against the witnessed state and kind. A
    //    period's kind is decided at its birth (a Normal period before the
    //    book's opening date is Historical), and a registered kind row
    //    (`admissibility.toml` `[[kind]]`) narrows the classes it admits,
    //    whatever its state: a Historical period admits only Migration. (A
    //    run's chunks reach only its Opening period or the Historical periods
    //    `check_history` verified at its Open, so a chunk never reaches a
    //    live period.)
    let pvid = period_vid(&book.calendar.id, &period.code);
    crate::op_witness::record_point_read(1);
    crate::op_witness::record_witness(1);
    let state_scalar = txn.vertex_property(db, pvid, property::STATE)?;
    let state = state_from_scalar(state_scalar.as_ref())
        .ok_or_else(|| KernelError::Corrupt(format!("period `{}` state mirror", period.code)))?;
    let kind_scalar = txn.vertex_property(db, pvid, property::PERIOD_KIND)?;
    // Every created period carries its kind, so a missing kind is a period
    // the calendar defines but nobody created (a lawful request ahead of
    // `fa period create`), unless the vertex exists without it (corruption).
    if kind_scalar.is_none() && txn.vertex(db, pvid)?.is_none() {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::PERIOD_UNKNOWN,
            exit::SAFETY,
            format!(
                "effective date {} falls in period `{}` of fiscal year {}, which was never created",
                proposal.effective_date.render(),
                period.code,
                period.fiscal_year
            ),
            "plan §7.3 (periods are created per fiscal year)",
            format!(
                "fa period create --fiscal-year {}, then fa period open {}",
                period.fiscal_year, period.code
            ),
        )
        .at("period", period.code.clone())
        .at("effective_date", proposal.effective_date.render())));
    }
    let born = crate::rows::kind_from_scalar(kind_scalar.as_ref())
        .ok_or_else(|| KernelError::Corrupt(format!("period `{}` kind mirror", period.code)))?;
    // 5'. The security policy epoch, a point witness exactly like the period
    //     state: an activation that commits first makes this post a
    //     first-committer-wins conflict (plan §14.2 `current-policy`).
    let epoch = policy::epoch_witness(&txn, db)?;
    let matrix =
        Admissibility::shared_embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if let Some(rule) = matrix.kind_rule(born)
        && !rule.admits(class_name)
    {
        if rule.refusal != code::PERIOD_LAW {
            return Err(KernelError::Corrupt(format!(
                "admissibility.toml refuses a {born:?} period with `{}`, not the period law's {}",
                rule.refusal,
                code::PERIOD_LAW
            )));
        }
        txn.abort();
        return Ok(Err(Refusal::new(
            code::PERIOD_LAW,
            exit::SAFETY,
            format!(
                "`{}` is a {born:?} period (before the book's opening date); it admits only {}, not `{class_name}`",
                period.code,
                rule.admits.join(", ")
            ),
            format!(
                "plan §7.2, Appendix C (admissibility.toml kind {born:?}: Historical periods admit only Migration)"
            ),
            "keep the entry's true effective date; history dated before the book's opening date enters only through a MigrationRun (plan §8.6), never by re-dating it into a live period",
        )
            .at("period", period.code.clone())
            .because(Why::Matrix {
                state: format!("{born:?}"),
                class: class_name.to_string(),
            })));
    }
    // 5''. A special period before the book's opening date (the registered
    //      pre_opening rule, ruling 3685) admits only its classes, whatever
    //      its state.
    if let Some(rule) = matrix.pre_opening()
        && rule.kinds.contains(&born)
        && rule.governs(born, period.end, crate::genesis::opening_date_in(&txn, db)?)
        && !rule.admits(class_name)
    {
        if rule.refusal != code::PERIOD_LAW {
            return Err(KernelError::Corrupt(format!(
                "admissibility.toml refuses a pre-opening {born:?} period with `{}`, not the period law's {}",
                rule.refusal,
                code::PERIOD_LAW
            )));
        }
        txn.abort();
        return Ok(Err(Refusal::new(
            code::PERIOD_LAW,
            exit::SAFETY,
            format!(
                "`{}` is a {born:?} period before the book's opening date; it admits only {}, not `{class_name}`",
                period.code,
                rule.admits.join(", ")
            ),
            rule.cite.clone(),
            "keep the entry's true effective date; history dated before the book's opening date enters only through a MigrationRun (plan §8.6), never by re-dating it into a live period",
        )
            .at("period", period.code.clone())
            .because(Why::Matrix {
                state: format!("{born:?}"),
                class: class_name.to_string(),
            })));
    }
    if let Some(rule) = matrix.special_period_rule(born)
        && !rule.admits(class_name)
    {
        if rule.refusal != code::PERIOD_LAW {
            return Err(KernelError::Corrupt(format!(
                "admissibility.toml special period {born:?} cites an unexpected refusal {}",
                rule.refusal
            )));
        }
        txn.abort();
        return Ok(Err(Refusal::new(
            code::PERIOD_LAW,
            exit::SAFETY,
            format!(
                "`{}` is a {born:?} period and does not admit `{class_name}`",
                period.code
            ),
            rule.cite.clone(),
            format!(
                "post `{class_name}` in a Normal period; this special period admits only {}",
                rule.admits.join(", ")
            ),
        )
        .at("period", period.code.clone())
        .because(Why::Matrix {
            state: format!("{born:?}"),
            class: class_name.to_string(),
        })));
    }
    let family = match &resolution {
        Some((_, Disposition::Posts { .. })) => "(Posts)",
        Some((_, Disposition::Voids)) => "(Voids)",
        Some((_, Disposition::Expires { .. })) | None => "",
    };
    let cell = format!(
        "admissibility.toml ({class_name}{family}, {})",
        state.name()
    );
    let matrix_approvals = match matrix.decide_disposition(class_name, state, is_release) {
        Some(Decision::Admit) => 0,
        Some(Decision::With { op, approvals }) => {
            let op = op.as_str();
            let needed = fa_policy::Op::from_name(op).ok_or_else(|| {
                KernelError::Corrupt(format!("admissibility.toml cites unregistered op `{op}`"))
            })?;
            // A private singleton close keeps the planner's Read/Post
            // authority. Its draft factory witnesses the independent
            // promoter's Close authority in this same publication; rehearsal
            // never publishes to trunk. No other matrix op is delegated.
            if !req.capability.holds(needed)
                && !(needed == fa_policy::Op::Close && closing_draft.is_some())
            {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    format!(
                        "`{class_name}` in a {} period requires capability op `{op}`",
                        state.name()
                    ),
                    cell,
                    format!(
                        "keep the entry's true effective date and obtain `{op}` from the book's steward (embedded posture: `--grant {op}`); never re-date an entry to escape the period law"
                    ),
                )
                .at("period", period.code.clone())
                .because(Why::Matrix {
                    state: state.name().to_string(),
                    class: class_name.to_string(),
                })
                .rerun_with(vec!["--grant".to_string(), op.to_string()])));
            }
            approvals
        }
        Some(Decision::Refuse) | None => {
            txn.abort();
            let fix = if state == fa_time::PeriodState::Future {
                format!(
                    "open period `{}` first: fa period open {}",
                    period.code, period.code
                )
            } else if matches!(resolution, Some((_, Disposition::Posts { .. }))) {
                format!(
                    "a {} period admits only a release of the hold: resolve it with Voids; a Posts resolution carries the date it actually posts, never one chosen to escape the period law",
                    state.name()
                )
            } else {
                // Lawful routes only (doctrine: never re-date an entry to
                // escape the period law; rulings 3397/3408, fa-l93 D8): the
                // classes this state's cells admit that this slice posts,
                // without case-bound cells (refused in this build), Migration
                // (its run's periods only) and Resolution (its own route).
                let posted = |class: &str| {
                    class != "Migration"
                        && class != "Allocation"
                        && class != "Revaluation"
                        && POSTED_CLASSES.iter().any(|c| c.name() == Some(class))
                };
                let postings: Vec<String> = matrix
                    .admitting(state, false)
                    .into_iter()
                    .filter(|(class, _)| {
                        posted(class)
                            && *class != "Resolution"
                            && matrix.note(class, state) != Some("case")
                    })
                    .map(|(class, decision)| match decision {
                        Decision::With { op, approvals: 0 } => format!("{class} (with `{op}`)"),
                        Decision::With { op, approvals: 1 } => {
                            format!("{class} (with `{op}` and 1 approval)")
                        }
                        Decision::With { op, approvals } => {
                            format!("{class} (with `{op}` and {approvals} approvals)")
                        }
                        Decision::Admit | Decision::Refuse => class.to_string(),
                    })
                    .collect();
                // Only Resolution has a release disposition. Asking the
                // matrix for release admission does not turn another class
                // (including case-bound Closing) into a releasable hold.
                let releases: Vec<String> = matrix
                    .admitting(state, true)
                    .into_iter()
                    .filter(|(class, _)| *class == "Resolution" && posted(class))
                    .map(|(class, _)| format!("{class} releases"))
                    .collect();
                let name = state.name();
                let mut fix = format!(
                    "keep the entry's true effective date; never re-date it to escape the period law: {}",
                    match (postings.is_empty(), releases.is_empty()) {
                        (false, _) => format!("a {name} period admits {}", postings.join(", ")),
                        (true, false) => format!(
                            "a {name} period admits no posting class in this build, only {}",
                            releases.join(", ")
                        ),
                        (true, true) => format!("a {name} period admits no entry in this build"),
                    }
                );
                if is_reversal {
                    fix.push_str(
                        "; a Reversal may instead be dated in the next Open period (Appendix B Reverse)",
                    );
                }
                if matches!(
                    state,
                    fa_time::PeriodState::Closed | fa_time::PeriodState::Locked
                ) {
                    fix.push_str(&format!(
                        "; a reopen of a {name} period is case-bound and refused in this build"
                    ));
                }
                fix.push_str("; `fa period list --json` shows each period's state");
                fix
            };
            return Ok(Err(Refusal::new(
                code::PERIOD_LAW,
                exit::SAFETY,
                format!(
                    "`{class_name}` is not admissible in period `{}` ({})",
                    period.code,
                    state.name()
                ),
                cell,
                fix,
            )
            .at("period", period.code.clone())
            .at("effective_date", proposal.effective_date.to_string())
            .because(Why::Matrix {
                state: state.name().to_string(),
                class: class_name.to_string(),
            })));
        }
    };
    // 5''. Segregation of duties (plan §14.3, FA-INV-10 `sod`): every cited
    //      approval is a witnessed Approval binding this proposal under the
    //      current epoch, and sod_policy.toml judges the set — on `admit`
    //      cells too, so an attached approval is never ignored. Balancing
    //      effects are not resolved yet, so that path performs the complete
    //      approval check at step 8 instead. It must establish the final
    //      digest before observing any cited approval record.
    //      The count is max(matrix, rule).
    let sod_key = fa_policy::sod::posting_key(
        class_name,
        state,
        matches!(resolution, Some((_, Disposition::Posts { .. }))),
    );
    let preparer = fa_policy::Party::for_capability(proposal.principal_ref, &req.capability);
    let balancing = proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::BALANCING_EXTENSION);
    // A case member's row is decided over its Approved case's approvals of
    // the manifest that names it, with the manifest's planners as the
    // case's preparers; it cites none of its own (plan §8.3).
    if let Some(member) = case_member {
        if !req.approvals.is_empty() {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::CASE_MEMBERSHIP,
                exit::REFUSAL,
                "a case's entry carries its case's approvals, never its own",
                "plan §8.3 (Approved: the approvals validating the case's manifest)",
                "post the case with `fa case post <case>`",
            )));
        }
        let gate = match crate::case::admit_member(&txn, db, book, proposal, member, &period.code)?
        {
            Ok(gate) => gate,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        };
        if let Err(r) = policy::authorize_approvals_in(
            &txn,
            db,
            book,
            &gate.approvals,
            &gate.digest,
            epoch,
            &sod_key,
            matrix_approvals,
            preparer,
            Some(&gate.preparers),
        )? {
            txn.abort();
            return Ok(Err(r));
        }
    } else if !balancing
        && !scratch_case
        && let Err(r) = policy::authorize_entry_approvals(
            &txn,
            db,
            book,
            &req.approvals,
            proposal,
            epoch,
            &sod_key,
            matrix_approvals,
            preparer,
        )?
    {
        txn.abort();
        return Ok(Err(r));
    }

    // 5a. Economic event citation (plan §4.1 Event, §4.5, FA-INV-05, bead fa-f3bo):
    //     when the proposal cites an Event vertex (via EVENT_REF_EXTENSION tag 6 or
    //     EntryOrigin::Rule { event_ref, .. }), witness that the Event vertex exists,
    //     carries non-empty evidence, and matches the cited event_digest.
    let cited_event = proposal.cited_event();
    if let Some((ev_vid, maybe_digest)) = cited_event {
        let Some(ev_row) = txn.vertex(db, ev_vid)? else {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::EVIDENCE_MINIMUM,
                exit::REFUSAL,
                format!(
                    "entry cites event {:032x} which does not exist in this book",
                    ev_vid.0
                ),
                "plan §4.1 Event, §4.5, FA-INV-05 (`event-closure`: every cited Event must exist as a committed Event vertex with non-empty evidence)",
                "record the economic event first with `fa event record` and cite its vid or code",
            )));
        };
        if !ev_row.labels.contains(&label::EVENT) {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::EVIDENCE_MINIMUM,
                exit::REFUSAL,
                format!("vertex {:032x} cited as an event is not an Event", ev_vid.0),
                "plan §4.1 Event, §4.5, FA-INV-05 (`event-closure`)",
                "cite an existing Event vertex (`fa event list --json`)",
            )));
        }
        let ev_payload = crate::rows::bytes(&ev_row, property::FA_PAYLOAD, "event._fa_payload")?;
        let ev_spec = fa_model::EventSpec::decode(&ev_payload)
            .map_err(|e| KernelError::Corrupt(format!("event._fa_payload: {e}")))?;
        if ev_spec.evidence.is_empty() {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::EVIDENCE_MINIMUM,
                exit::REFUSAL,
                format!("cited event `{}` carries no evidence", ev_spec.code),
                "FA-INV-05 (`event-closure`: every cited Event vertex cites non-empty evidence)",
                "record a valid Event with at least one evidence document citation",
            )));
        }
        if let Some(expected_digest) = maybe_digest {
            let stored_digest =
                crate::rows::bytes(&ev_row, property::FA_DIGEST, "event._fa_digest")?;
            if stored_digest.as_slice() != expected_digest.as_slice() {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    format!(
                        "entry cites event `{}` ({:032x}) with mismatched event_digest",
                        ev_spec.code, ev_vid.0
                    ),
                    "plan §4.1 Event, §4.9 (event citation binds the committed event_digest)",
                    "re-read the Event (`fa event show`) and cite its committed event_digest",
                )));
            }
        }
    }

    // 5a'. Canon provenance (plan §10.3, FA-INV-05 `rule-reproduction`): a
    //      rule-derived entry posts only when its version, in force on its
    //      effective date, re-run over the witnessed event with its recorded
    //      inputs, reproduces everything a derivation determines.
    if let Err(refusal) = crate::rule::verify_rule_origin(&txn, db, book, proposal)? {
        txn.abort();
        return Ok(Err(refusal));
    }

    // 5b. Evidence minimum (plan §9.2, FA-INV-05 `evidence-minimum`): every
    //     citation names a document this book holds under its exact
    //     commitment, read as a witness of this transaction, as is the
    //     Reviewed attestation of each self-sourced one and, where the class
    //     admits one, the preparer's ManualAssertion; the class's registered
    //     minimum holds. A balancing request has not resolved its amounts yet:
    //     defer its complete evidence check to step 8 so a ManualAssertion binds
    //     the actual proposal, under the same transaction, before anything is
    //     staged. Nothing posts without a why.
    let evidence_policy =
        EvidencePolicy::shared_embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let stage_allocation_driver = match admission {
        Admission::Plan => preview_allocation_driver,
        Admission::VerifiedPlan(plan) => plan.stages_allocation_driver(),
        _ => false,
    };
    let driver_intake = if stage_allocation_driver {
        let basis = allocation.as_ref().ok_or_else(|| {
            KernelError::Corrupt("only an allocation plan may stage its driver".into())
        })?;
        match crate::upload::stage_allocation_driver(
            &mut txn,
            db,
            book,
            &req.capability,
            evidence_policy,
            basis,
        )? {
            Ok(effect) => effect,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        }
    } else {
        None
    };
    let evidence = if balancing {
        None
    } else {
        match resolve_evidence(&txn, db, evidence_policy, proposal)? {
            Ok(evidence) => Some(evidence),
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        }
    };

    // The driver citation above is witnessed under the same transaction.
    // Zero shares omit journal legs, not account legality or dependencies.
    if let Some(basis) = &allocation
        && let Err(refusal) = crate::allocation::witness_targets(
            &txn,
            db,
            book,
            basis,
            proposal,
            &req.capability,
            scope.as_ref(),
            admission.effect_branch(proposal.branch_id),
        )?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // A new exact reversal inherits its original valuation. This is derived
    // only after recorded retries have returned, from witnessed immutable
    // ancestry; its own posting date and period still govern every other law.
    let (fx_origin, valuation_ancestors) = match (&fx_claim, reversal_target) {
        (Some(claim), Some(target))
            if matches!(
                claim.law,
                crate::fx::FxLawId::SpotClose
                    | crate::fx::FxLawId::PeriodAverage
                    | crate::fx::FxLawId::TranslationCurrentRate
                    | crate::fx::FxLawId::RemeasurementTemporal
                    | crate::fx::FxLawId::SettlementCarryingBasis
                    | crate::fx::FxLawId::SettlementAllocatedCarrying
                    | crate::fx::FxLawId::SettlementSpotCarrying
                    | crate::fx::FxLawId::YearEndCloseCarrying
            ) =>
        {
            match reversal_fx_origin(&txn, db, ctx, book, proposal, target)? {
                Ok((origin, period, ancestors)) => (Some((origin, period)), ancestors),
                Err(refusal) => {
                    txn.abort();
                    return Ok(Err(refusal));
                }
            }
        }
        _ => (None, Vec::new()),
    };
    if let Some(claim) = &fx_claim
        && let Err(refusal) = crate::fx::verify_in_txn(
            &txn,
            db,
            &spec,
            &period,
            &book.units,
            &leg_entities,
            proposal,
            claim,
            fx_origin.as_ref().map(|(origin, period)| (origin, period)),
        )?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // 6. Account and native subledger laws are shared with automatic effects.
    let accounts = match admit_accounts(
        db,
        book,
        proposal.class,
        proposal.effective_date,
        &proposal.legs,
        |vid| {
            crate::op_witness::record_point_read(1);
            Ok(txn.vertex(db, vid)?)
        },
    )? {
        Ok(accounts) => accounts,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Err(refusal) = crate::case::validate_prior_period_adjustment(
        &txn,
        db,
        ctx,
        book,
        proposal,
        &req.capability,
        admission,
        &period,
        &accounts,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if accounts
        .iter()
        .any(|a| fa_model::AccountType(a.account_type).is_memo())
        || proposal
            .unit_totals
            .iter()
            .any(|t| is_deferred_single_sided_unit(fa_money::UnitId(t.unit_id)))
    {
        let mut monetary_legs = Vec::new();
        let mut monetary_entities = Vec::new();
        let mut memo_legs = Vec::new();
        let mut memo_entities = Vec::new();
        let mut statistical_balanced_legs = Vec::new();
        let mut statistical_balanced_entities = Vec::new();
        for ((leg, account), entity) in proposal
            .legs
            .iter()
            .zip(&accounts)
            .zip(leg_entities.iter().cloned())
        {
            let kind = fa_model::AccountType(account.account_type);
            if kind.is_balanced_memo() {
                memo_legs.push(leg.clone());
                memo_entities.push(entity);
            } else if kind.is_statistical() {
                if !is_deferred_single_sided_unit(leg.amount.unit) {
                    statistical_balanced_legs.push(leg.clone());
                    statistical_balanced_entities.push(entity);
                }
            } else {
                monetary_legs.push(leg.clone());
                monetary_entities.push(entity);
            }
        }
        for (label_kind, subset_legs, subset_entities) in [
            ("monetary", &monetary_legs, &monetary_entities),
            ("memo", &memo_legs, &memo_entities),
            (
                "statistical",
                &statistical_balanced_legs,
                &statistical_balanced_entities,
            ),
        ] {
            let mut by_unit: BTreeMap<fa_money::UnitId, (i128, i128)> = BTreeMap::new();
            for leg in subset_legs {
                let slot = by_unit.entry(leg.amount.unit).or_insert((0, 0));
                match leg.side {
                    fa_money::Side::Debit => {
                        slot.0 = slot
                            .0
                            .checked_add(leg.amount.mantissa)
                            .ok_or_else(|| KernelError::Corrupt("leg sum overflow".into()))?;
                    }
                    fa_money::Side::Credit => {
                        slot.1 = slot
                            .1
                            .checked_add(leg.amount.mantissa)
                            .ok_or_else(|| KernelError::Corrupt("leg sum overflow".into()))?;
                    }
                }
            }
            if let Some((&unit, &(debits, credits))) = by_unit.iter().find(|(_, (d, c))| d != c) {
                txn.abort();
                let u = book
                    .units
                    .get(unit)
                    .map_or_else(|| format!("unit {}", unit.0), |u| u.code.clone());
                let render = |mantissa: i128| shown(book, unit, mantissa);
                // The short side and the gap a leg on it would close; the
                // kernel names it and never posts it (doctrine 4).
                let (short, gap) = if debits > credits {
                    ("credit", debits.checked_sub(credits))
                } else {
                    ("debit", credits.checked_sub(debits))
                };
                let gap = gap.map_or_else(|| "more than i128 can hold".to_string(), render);
                return Ok(Err(Refusal::new(
                    code::UNBALANCED,
                    exit::REFUSAL,
                    format!(
                        "{label_kind} legs are unbalanced in {u}: debits {} != credits {} (memo, off-balance, and statistical accounts sit outside the monetary balance law and never balance monetary legs)",
                        render(debits),
                        render(credits)
                    ),
                    "FA-INV-01 (`memo`: memo/off-balance accounts balance within their partition; statistical accounts admit single-sided legs only in registered statistical quantity units; plan §4.2)",
                    format!(
                        "add a {short} leg of {gap} to the {label_kind} account that explains it, or correct the legs that are wrong; the kernel never invents one. Only Statistical accounts admit single-sided legs in statistical quantity units (EACH, HOUR)"
                    ),
                )
                .at("partition", label_kind)
                .at("unit", u.clone())
                .at("debits", render(debits))
                .at("credits", render(credits))
                .at("short_side", short)
                .at("gap", gap)
                .because(Why::Law(
                    if label_kind == "monetary" {
                        "FA-INV-01.per-unit"
                    } else {
                        "FA-INV-01.memo"
                    }
                    .to_string(),
                ))));
            }
            if let Some(r) = entity::per_entity_refusal(subset_legs, subset_entities, &book.units)?
            {
                txn.abort();
                return Ok(Err(r));
            }
        }
    }
    // 7a. Application law (plan §5.7): each settlement names a witnessed,
    //     posted, unreversed target leg on the same account and unit with
    //     the opposite side, and the amount fits the target's open amount
    //     (original − applied). The `applied` mirror is read as a point
    //     witness, so a concurrent application is a first-committer-wins
    //     conflict, never an over-application.
    let mut applications: Vec<(u16, VId, i128)> = Vec::new();
    let mut foreign_application_chain = false;
    let mut undo: Vec<(u16, VId, i128)> = Vec::new();
    let mut applied_delta: BTreeMap<VId, (i128, i128)> = BTreeMap::new();
    // Nothing is staged during these laws. Keep each authenticated target
    // and its live-lineage proof only for this preparation. Repeated
    // applications no longer decode and walk all of that target's mirrors.
    // Earlier atomic batch members remain visible through txn, and a later
    // member gets its own cache after that staged prefix has changed.
    // Release the decoded payload at its final application: a bulk receipt
    // citing distinct targets never retains all of their payloads together.
    let mut settlement_uses: BTreeMap<VId, usize> = BTreeMap::new();
    for settlement in proposal.legs.iter().flat_map(|leg| &leg.settles) {
        *settlement_uses.entry(settlement.target.vid).or_default() += 1;
    }
    let mut settlement_targets: BTreeMap<VId, (Entry, bool)> = BTreeMap::new();
    let mut settlement_capacities: BTreeMap<VId, i128> = BTreeMap::new();
    let mut settlement_work = SettlementWork::default();
    for (i, leg) in proposal.legs.iter().enumerate() {
        let ordinal =
            u16::try_from(i).map_err(|_| KernelError::Corrupt("more than u16 legs".into()))?;
        for (j, s) in leg.settles.iter().enumerate() {
            let cached_targets = settlement_targets.len();
            let (target, lineage_checked) = match settlement_targets.entry(s.target.vid) {
                MapEntry::Occupied(slot) => slot.into_mut(),
                MapEntry::Vacant(slot) => {
                    let Some(row) = txn.vertex(db, s.target.vid)? else {
                        txn.abort();
                        return Ok(Err(no_settle_target(i, s.target.vid)));
                    };
                    if !row.labels.contains(&label::ENTRY) {
                        txn.abort();
                        return Ok(Err(Refusal::new(
                            code::SETTLE_TARGET,
                            exit::REFUSAL,
                            format!("leg {i}: {:032x} is not an entry", s.target.vid.0),
                            "plan §5.7 (a settlement cites an entry's leg)",
                            "cite the entry vid from `fa open-items`",
                        )));
                    }
                    let (target, _) =
                        checked_entry_staged_counted(&txn, db, &row, &mut settlement_work)?;
                    settlement_work.peak_cached_target_entries = settlement_work
                        .peak_cached_target_entries
                        .max(cached_targets + 1);
                    slot.insert((target, false))
                }
            };
            if target.entry_digest != s.target.entry_digest {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::SETTLE_TARGET,
                    exit::REFUSAL,
                    format!(
                        "leg {i}: the handle's entry_digest does not match entry {:032x}",
                        s.target.vid.0
                    ),
                    "plan §4.9 (EntryRef is self-verifying)",
                    "re-read the entry and cite its current entry_digest",
                )));
            }
            let open_item_class =
                target.proposal.class.carries_open_items() && !target.proposal.legs.is_empty();
            if !open_item_class {
                txn.abort();
                let acct = &accounts[i].code;
                return Ok(Err(Refusal::new(
                    code::SETTLE_TARGET,
                    exit::REFUSAL,
                    format!(
                        "leg {i}: entry {:032x} is a {}, which carries no open item",
                        s.target.vid.0,
                        target.proposal.class.name().unwrap_or("?")
                    ),
                    "plan §5.7 (open items are posted legs; a hold, a release, or a reversal leg is not one)",
                    format!("apply to the posted entry; `fa open-items --account {acct}`"),
                )
                .at("leg", i)
                .at("entry", format!("{:032x}", s.target.vid.0))));
            }
            // A migrated leg is open iff its run is Finalized and its chunk
            // counts (ruling 3733 C1); the run state is a point witness.
            if let Err(r) = migration::witness_open_item(&txn, db, s.target.vid, target, i)? {
                txn.abort();
                return Ok(Err(r));
            }
            // Liveness is a lineage predicate (plan §8.2): a reversed entry
            // nets to zero, and a reversed reversal revives it; a chain of any
            // length is legal, so the walk is bounded only by a cycle check
            // (impossible for honest identities, corruption otherwise). Each
            // hop is a witnessed point read, so a concurrent reversal conflicts.
            if !*lineage_checked {
                let mut reversed = false;
                let mut current = s.target.vid;
                let mut seen: BTreeSet<VId> = BTreeSet::new();
                // Existence only: a label point read, never the reversal's row.
                loop {
                    settlement_work.reversal_points_checked += 1;
                    if txn
                        .vertex_has_label(db, reversal_vid(current), label::ENTRY)?
                        .is_none()
                    {
                        break;
                    }
                    if !seen.insert(current) {
                        return Err(KernelError::Corrupt(format!(
                            "reversal lineage of {:032x} cycles",
                            s.target.vid.0
                        )));
                    }
                    reversed = !reversed;
                    current = reversal_vid(current);
                }
                if reversed {
                    txn.abort();
                    return Ok(Err(Refusal::new(
                        code::SETTLE_TARGET,
                        exit::REFUSAL,
                        format!(
                            "leg {i}: entry {:032x} is reversed; nothing of it is open",
                            s.target.vid.0
                        ),
                        "plan §8.2 (a reversed entry nets to zero)",
                        "apply to the replacement entry, or post a new open item",
                    )));
                }
                *lineage_checked = true;
            }
            let Some(target_leg) = target.proposal.legs.get(usize::from(s.ordinal)) else {
                txn.abort();
                let candidates: Vec<String> = (0..target.proposal.legs.len())
                    .filter(|&k| {
                        let tl = &target.proposal.legs[k];
                        tl.account_ref == leg.account_ref
                            && tl.amount.unit == leg.amount.unit
                            && tl.side != leg.side
                    })
                    .chain(0..target.proposal.legs.len())
                    .map(|k| k.to_string())
                    .collect();
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "leg {i}: entry {:032x} has {} legs, no ordinal {}",
                        s.target.vid.0,
                        target.proposal.legs.len(),
                        s.ordinal
                    ),
                    "plan §5.7",
                    format!(
                        "`fa entry show {:032x}` and name the 0-based leg being settled",
                        s.target.vid.0
                    ),
                )
                .at("leg", i)
                .at("settles", j)
                .at("entry", format!("{:032x}", s.target.vid.0))
                .or_field_change(
                    format!("legs[{i}].settles[{j}].ordinal"),
                    candidates,
                )));
            };
            if target_leg.account_ref != leg.account_ref
                || target_leg.amount.unit != leg.amount.unit
                || target_leg.side == leg.side
            {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "leg {i} does not settle entry {:032x} leg {}: an application is the opposite side on the same account and unit",
                        s.target.vid.0, s.ordinal
                    ),
                    "plan §5.7 (a receipt settles a debit-side open item in the same unit)",
                    "apply the leg on the open item's account with the opposite side",
                )));
            }
            let target_entity =
                entity::leg_entity(&spec, target_leg).or_else(|| match spec.entities.as_slice() {
                    [only] => Some(only.code.clone()),
                    _ => None,
                });
            let leg_entity = leg_entities.get(i).and_then(Option::as_deref);
            let other_dims_match = target_leg
                .dimension_set
                .iter()
                .filter(|(d, _)| *d != fa_model::LEGAL_ENTITY_DIMENSION)
                .eq(leg
                    .dimension_set
                    .iter()
                    .filter(|(d, _)| *d != fa_model::LEGAL_ENTITY_DIMENSION));
            if target_entity.as_deref() != leg_entity || !other_dims_match {
                txn.abort();
                let applying_who = leg_entity.unwrap_or("(the book)");
                let target_who = target_entity.as_deref().unwrap_or("(the book)");
                return Ok(Err(Refusal::new(
                    code::SETTLE_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "leg {i} (entity `{applying_who}`) does not settle entry {:032x} leg {} (entity `{target_who}`): an application must match the open item's legal entity and balancing dimensions",
                        s.target.vid.0, s.ordinal
                    ),
                    "plan §4.1, §5.2, §5.7 (per-entity open-item settlement)",
                    format!(
                        "apply an entry for entity `{target_who}` with matching balancing dimensions; cross-entity settlement requires an intercompany transfer first"
                    ),
                )));
            }
            let target_leg_vid = leg_vid(s.target.vid, s.ordinal);
            if let MapEntry::Vacant(slot) = applied_delta.entry(target_leg_vid) {
                let leg_row = txn.vertex(db, target_leg_vid)?.ok_or_else(|| {
                    KernelError::Corrupt("settlement target leg row missing".into())
                })?;
                slot.insert((applied_witness(&leg_row)?, 0));
            }
            let (witnessed, delta) = applied_delta
                .get_mut(&target_leg_vid)
                .ok_or_else(|| KernelError::Corrupt("applied witness".into()))?;
            // What the target leg itself applied to others consumed it too.
            // This immutable capacity is separate from the growing applied
            // delta. Compute it lazily after the original witness/shape checks
            // so both the first corruption error and its precedence stay the
            // same, without rescanning every outgoing settlement on each use.
            let capacity = match settlement_capacities.entry(target_leg_vid) {
                MapEntry::Occupied(slot) => *slot.get(),
                MapEntry::Vacant(slot) => {
                    let mut consumed: i128 = 0;
                    for t in &target_leg.settles {
                        settlement_work.target_settlement_links_checked += 1;
                        consumed = consumed
                            .checked_add(t.amount.mantissa)
                            .ok_or_else(|| KernelError::Corrupt("applied_out overflow".into()))?;
                    }
                    let capacity = target_leg
                        .amount
                        .mantissa
                        .checked_sub(consumed)
                        .ok_or_else(|| {
                            KernelError::Corrupt("applied_out exceeds the leg".into())
                        })?;
                    *slot.insert(capacity)
                }
            };
            if *witnessed > capacity {
                return Err(KernelError::Corrupt(format!(
                    "leg {:032x} applied mirror {} exceeds its capacity {capacity}; `fa verify open-items` names it",
                    target_leg_vid.0, *witnessed
                )));
            }
            let open = capacity
                .checked_sub(*witnessed)
                .and_then(|o| o.checked_sub(*delta))
                .ok_or_else(|| KernelError::Corrupt("open amount underflow".into()))?;
            if s.amount.mantissa > open {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::OVER_APPLICATION,
                    exit::REFUSAL,
                    format!(
                        "leg {i} applies {} to entry {:032x} leg {}, but only {} is open",
                        shown(book, s.amount.unit, s.amount.mantissa),
                        s.target.vid.0,
                        s.ordinal,
                        shown(book, s.amount.unit, open)
                    ),
                    "plan §5.7 (over-application is refused with the open amount)",
                    format!(
                        "apply at most {}; the remainder is a new open item or an unapplied receipt",
                        shown(book, s.amount.unit, open)
                    ),
                )
                .at("leg", i)
                .at("settles", j)
                .at("entry", format!("{:032x}", s.target.vid.0))
                .at("ordinal", u64::from(s.ordinal))
                .at("open", shown(book, s.amount.unit, open))
                .or_field_change(
                    format!("legs[{i}].settles[{j}].amount"),
                    vec![shown(book, s.amount.unit, open)],
                )));
            }
            *delta = delta
                .checked_add(s.amount.mantissa)
                .ok_or_else(|| KernelError::Corrupt("applied overflow".into()))?;
            applications.push((ordinal, target_leg_vid, s.amount.mantissa));
            let remaining = settlement_uses
                .get_mut(&s.target.vid)
                .ok_or_else(|| KernelError::Corrupt("settlement target use count".into()))?;
            *remaining -= 1;
            if *remaining == 0 {
                settlement_targets.remove(&s.target.vid);
                settlement_uses.remove(&s.target.vid);
            }
        }
    }

    // 7. Reversal law (plan §4.4): the witnessed target exists, its digest
    //    matches the handle, and the legs are its exact side-swap.
    if let Some(target) = reversal_target {
        let Some(row) = txn.vertex(db, target.vid)? else {
            txn.abort();
            return Ok(Err(no_reversal_target(target.vid)));
        };
        if !row.labels.contains(&label::ENTRY) {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::REVERSAL_TARGET,
                exit::REFUSAL,
                format!("{:032x} is not an entry", target.vid.0),
                "plan §4.4 (a reversal cites an entry)",
                "cite the entry's vid from the posted event or `fa entry show`",
            )));
        }
        let (original, original_recorded_at) = checked_entry_staged(&txn, db, &row)?;
        if original.entry_digest != target.entry_digest {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::REVERSAL_TARGET,
                exit::REFUSAL,
                format!(
                    "the handle's entry_digest does not match entry {:032x}",
                    target.vid.0
                ),
                "plan §4.9 (EntryRef is self-verifying)",
                "re-read the entry and cite its current entry_digest",
            )));
        }
        // Only a class the registered target table admits is reversible
        // (plan §8.2, supersession_kinds.toml): it admits or refuses every
        // class explicitly, and Palimpsest's check is its one reading.
        match fa_palimpsest::check_target_reversible(&original.proposal) {
            Ok(()) => {}
            Err(fa_palimpsest::PalimpsestError::TargetClassNotReversible {
                class,
                why,
                corrective_route,
            }) => {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::REVERSAL_TARGET,
                    exit::REFUSAL,
                    format!("entry {:032x} is a {class}: {why}", target.vid.0),
                    "plan §8.2 (a reversal negates posted legs; supersession_kinds.toml target_class)",
                    format!(
                        "inspect the target with `fa entry show {:032x}`; {corrective_route}",
                        target.vid.0
                    ),
                )
                .at("entry", format!("{:032x}", target.vid.0))));
            }
            Err(error) => {
                return Err(KernelError::Corrupt(format!(
                    "supersession_kinds.toml: {error}"
                )));
            }
        }
        let target_fy = book
            .calendar
            .fiscal_year_of(original.proposal.effective_date)?;
        let target_periods = book.calendar.periods_for_year(target_fy)?;
        let target_period = resolve_period(
            &target_periods,
            original.proposal.effective_date,
            original
                .proposal
                .effective_period
                .as_ref()
                .map(|p| p.code.as_str()),
        )
        .map_err(|error| {
            KernelError::Corrupt(format!(
                "reversal target {:032x} has no fiscal period: {error:?}",
                target.vid.0
            ))
        })?;
        // Civil dates alone cannot decide this: the normal year-end period
        // and its adjustment/closing periods share the same last day.
        if period.chronological_key() < target_period.chronological_key() {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::REVERSAL_PERIOD,
                exit::REFUSAL,
                format!(
                    "reversal period `{}` precedes target period `{}` in the fiscal calendar",
                    period.code, target_period.code
                ),
                "plan §8.1 (Reversal: same or later period)",
                format!(
                    "post the reversal in `{}` if its class is permitted there, or a later open Normal period",
                    target_period.code
                ),
            )
            .at("period", period.code.clone())
            .at("target_period", target_period.code.clone())
            .or_field_change(
                "effective",
                vec![original.proposal.effective_date.render()],
            )));
        }
        // A reversal cancels the target's committed functional carrying
        // values as well as its native amounts. Repricing an exact native
        // side-swap under another otherwise valid quote would leave a new
        // functional balance. Compare the complete retained law/rate/residual
        // claim here, after exact recorded-outcome recognition above.
        if !exact_side_swap(&original.proposal, proposal) {
            txn.abort();
            return Ok(Err(reversal_shape(target.vid)));
        }
        if let Err(refusal) = crate::carrying::validate_reversal(
            db,
            ctx,
            book,
            target,
            &original.proposal,
            proposal,
            txn.basis(),
        )? {
            txn.abort();
            return Ok(Err(refusal));
        }
        // 7c. Application effects (plan §5.7, §8.2): a target or any ancestor
        //     in its witnessed reversal chain with live applications against its
        //     legs is not reversed — the applying entries come first; the
        //     target's own applications are undone exactly as derived UNSETTLES
        //     effects, never re-entered. Native application effects alternate
        //     with reversal parity. Reapplication rechecks current target
        //     liveness and capacity; it cannot reclaim amounts used elsewhere.
        let mut anc_vid = target.vid;
        let mut anc_entry = original.clone();
        let mut anc_recorded_at = original_recorded_at;
        let mut undo_applications = true;
        let mut seen_ancestors: BTreeSet<VId> = BTreeSet::new();
        loop {
            if !seen_ancestors.insert(anc_vid) {
                return Err(KernelError::Corrupt(format!(
                    "reversal ancestry of {:032x} cycles",
                    target.vid.0
                )));
            }
            for (i, anc_leg) in anc_entry.proposal.legs.iter().enumerate() {
                let ordinal = u16::try_from(i)
                    .map_err(|_| KernelError::Corrupt("more than u16 legs".into()))?;
                let lvid = leg_vid(anc_vid, ordinal);
                let row = txn.vertex(db, lvid)?.ok_or_else(|| {
                    KernelError::Corrupt("reversal target leg row missing".into())
                })?;
                let live = applied_witness(&row)?;
                if live != 0 {
                    txn.abort();
                    let acct = accounts
                        .get(i)
                        .filter(|_| {
                            proposal.legs.get(i).map(|l| l.account_ref) == Some(anc_leg.account_ref)
                        })
                        .map(|a| a.code.clone())
                        .unwrap_or_else(|| "<code>".to_string());
                    return Ok(Err(Refusal::new(
                        code::LIVE_APPLICATIONS,
                        exit::REFUSAL,
                        format!(
                            "leg {i} of entry {:032x} has {live} applied against it",
                            anc_vid.0
                        ),
                        "plan §5.7 (reversing an open item with live applications would strand them)",
                        format!(
                            "reverse the applying entries first (`fa open-items --account {acct}` lists them), then reverse this entry"
                        ),
                    )
                    .at("leg", i)
                    .at("entry", format!("{:032x}", anc_vid.0))));
                }
            }
            if anc_entry.proposal.class == EntryClass::REVERSAL
                && let [first] = anc_entry.proposal.supersession.as_slice()
            {
                let next_vid = first.target.vid;
                let grand = txn
                    .vertex(db, next_vid)?
                    .ok_or_else(|| KernelError::Corrupt("reversal ancestor is missing".into()))?;
                let (grand, recorded_at) = checked_entry_staged(&txn, db, &grand)?;
                if grand.entry_digest != first.target.entry_digest {
                    return Err(KernelError::Corrupt(
                        "reversal ancestor disagrees with its retained handle".into(),
                    ));
                }
                anc_vid = next_vid;
                anc_entry = grand;
                anc_recorded_at = recorded_at;
                undo_applications = !undo_applications;
            } else {
                break;
            }
        }
        // Retain the original, source-bound application and its exact sign.
        // Native mirror checks below still precede the functional carrying
        // preflight, including the original allocated release's route proof.
        if anc_vid != target.vid
            && anc_entry
                .proposal
                .legs
                .iter()
                .any(|leg| !leg.settles.is_empty())
            && (anc_entry.proposal.base_totals.is_some()
                || anc_entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.base_amount.is_some()))
        {
            let supported = anc_entry
                .proposal
                .base_totals
                .as_ref()
                .is_some_and(|totals| {
                    matches!(
                        crate::fx::FxLawId::from_oid(&totals.fx_law_oid),
                        Some(
                            crate::fx::FxLawId::SettlementCarryingBasis
                                | crate::fx::FxLawId::SettlementSpotCarrying
                                | crate::fx::FxLawId::SettlementAllocatedCarrying
                        )
                    )
                })
                && anc_entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| foreign_currency(leg.amount.unit) && !leg.settles.is_empty());
            if !supported {
                txn.abort();
                return Ok(Err(not_implemented(
                    "re-application by reversing a reversal",
                )));
            }
            foreign_application_chain = true;
        }
        for (i, oleg) in anc_entry.proposal.legs.iter().enumerate() {
            let ordinal =
                u16::try_from(i).map_err(|_| KernelError::Corrupt("more than u16 legs".into()))?;
            for s in &oleg.settles {
                // Each entry the undo touches is bound to its mirrors first.
                let row = txn
                    .vertex(db, s.target.vid)?
                    .ok_or_else(|| KernelError::Corrupt("an applied-to entry is missing".into()))?;
                let (applied_to, _) = checked_entry_staged(&txn, db, &row)?;
                if applied_to.entry_digest != s.target.entry_digest {
                    return Err(KernelError::Corrupt(
                        "application ancestor target disagrees with its retained handle".into(),
                    ));
                }
                if !undo_applications {
                    if let Err(refusal) =
                        migration::witness_open_item(&txn, db, s.target.vid, &applied_to, i)?
                    {
                        txn.abort();
                        return Ok(Err(refusal));
                    }
                    if entry_is_reversed(&txn, db, s.target.vid)? {
                        txn.abort();
                        return Ok(Err(Refusal::new(
                            code::SETTLE_TARGET,
                            exit::REFUSAL,
                            "reversing this reversal would reapply to a reversed open item",
                            "plan §5.7, §8.2 (reapplication requires a live open item)",
                            "correct the source item's lineage first, or post an explicit new application",
                        ).at("entry", format!("{:032x}", s.target.vid.0))));
                    }
                }
                let target_leg_vid = leg_vid(s.target.vid, s.ordinal);
                if let MapEntry::Vacant(slot) = applied_delta.entry(target_leg_vid) {
                    let leg_row = txn.vertex(db, target_leg_vid)?.ok_or_else(|| {
                        KernelError::Corrupt("undo target leg row missing".into())
                    })?;
                    slot.insert((applied_witness(&leg_row)?, 0));
                }
                let (witnessed, delta) = applied_delta
                    .get_mut(&target_leg_vid)
                    .ok_or_else(|| KernelError::Corrupt("applied witness".into()))?;
                if undo_applications {
                    *delta = delta
                        .checked_sub(s.amount.mantissa)
                        .ok_or_else(|| KernelError::Corrupt("applied underflow".into()))?;
                    undo.push((ordinal, target_leg_vid, s.amount.mantissa));
                } else {
                    let applied_leg = applied_to
                        .proposal
                        .legs
                        .get(usize::from(s.ordinal))
                        .ok_or_else(|| {
                            KernelError::Corrupt(
                                "application ancestor target leg is missing".into(),
                            )
                        })?;
                    let consumed = applied_leg.settles.iter().try_fold(0i128, |sum, settle| {
                        sum.checked_add(settle.amount.mantissa)
                            .ok_or_else(|| KernelError::Corrupt("applied_out overflow".into()))
                    })?;
                    let capacity = applied_leg
                        .amount
                        .mantissa
                        .checked_sub(consumed)
                        .ok_or_else(|| {
                            KernelError::Corrupt("applied_out exceeds the leg".into())
                        })?;
                    let open = capacity
                        .checked_sub(*witnessed)
                        .and_then(|remaining| remaining.checked_sub(*delta))
                        .filter(|remaining| *remaining >= 0)
                        .ok_or_else(|| {
                            KernelError::Corrupt("reapplication capacity is corrupt".into())
                        })?;
                    if s.amount.mantissa > open {
                        txn.abort();
                        return Ok(Err(Refusal::new(
                            code::OVER_APPLICATION,
                            exit::REFUSAL,
                            format!("reapplication requires {}, but only {} is open", shown(book, s.amount.unit, s.amount.mantissa), shown(book, s.amount.unit, open)),
                            "plan §5.7 (reapplication cannot exceed current open capacity)",
                            "reverse the conflicting application first, or post a new application bounded by the remaining open amount",
                        ).at("entry", format!("{:032x}", s.target.vid.0)).at("ordinal", u64::from(s.ordinal))));
                    }
                    *delta = delta
                        .checked_add(s.amount.mantissa)
                        .ok_or_else(|| KernelError::Corrupt("applied overflow".into()))?;
                    applications.push((ordinal, target_leg_vid, s.amount.mantissa));
                }
            }
        }
        if foreign_application_chain {
            if !matches!(
                admission,
                Admission::Commit | Admission::Plan | Admission::VerifiedPlan(_)
            ) && carrying_reversal_draft.is_none()
            {
                txn.abort();
                return Ok(Err(crate::carrying::unsupported_reversal_compound()));
            }
            // Named reversal witnesses use the ordinary Post authority above.
            // Carrying history follows the same source admission as a fresh
            // settlement: whole-book Read/Post, or the private confined-draft
            // path whose complete named ancestry was admitted by footprint.
            if !admission.admits_confined_draft_sources(&req.capability)
                && let Err(refusal) = crate::revaluation::authorize(db, book, &req.capability)?
            {
                txn.abort();
                return Ok(Err(refusal));
            }
            if let Err(refusal) = crate::carrying::validate_application_reversal(
                db,
                ctx,
                book,
                (&anc_entry.proposal, anc_recorded_at),
                proposal.effective_date,
                undo_applications,
                txn.basis(),
            )? {
                txn.abort();
                return Ok(Err(refusal));
            }
        }
    }

    // 7b. Resolution law (plan §5.4): the witnessed target is a Pending whose
    //     digest matches the handle; a Posts sub-vector is drawn leg by leg
    //     from it (same account, unit, side, dimensions; 0 < posted ≤
    //     reserved). Balance per unit was checked in step 2. The hold's legs
    //     are kept: a resolution releases all of them (step 7d).
    let mut hold: Option<EntryPayload> = None;
    let mut hold_seq: Option<CommitSeq> = None;
    if let Some((target, disposition)) = &resolution {
        crate::op_witness::record_point_read(1);
        crate::op_witness::record_witness(1);
        let Some(row) = txn.vertex(db, target.vid)? else {
            txn.abort();
            return Ok(Err(no_resolution_target(target.vid)));
        };
        if !row.labels.contains(&label::ENTRY) {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::RESOLUTION_TARGET,
                exit::REFUSAL,
                format!("{:032x} is not an entry", target.vid.0),
                "plan §5.4 (a resolution cites a pending entry)",
                "cite the hold's vid from the posted event or `fa entry show`",
            )));
        }
        let (pending_entry, _) = checked_entry_staged(&txn, db, &row)?;
        if pending_entry.entry_digest != target.entry_digest {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::RESOLUTION_TARGET,
                exit::REFUSAL,
                format!(
                    "the handle's entry_digest does not match entry {:032x}",
                    target.vid.0
                ),
                "plan §4.9 (EntryRef is self-verifying)",
                "re-read the entry and cite its current entry_digest",
            )));
        }
        if pending_entry.proposal.class != EntryClass::PENDING {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::RESOLUTION_TARGET,
                exit::REFUSAL,
                format!(
                    "entry {:032x} is a {}, not a Pending",
                    target.vid.0,
                    pending_entry.proposal.class.name().unwrap_or("?")
                ),
                "plan §5.4 (only a pending entry is resolved)",
                format!(
                    "inspect the entry with `fa entry show {:032x}`; name the pending entry; a posted entry is corrected with a Reversal",
                    target.vid.0
                ),
            )
            .at("entry", format!("{:032x}", target.vid.0))));
        }
        // A named proportional resolution binds its exact rate and law in
        // immutable extension 35. Recompute only after the pending EntryRef
        // has authenticated the source, using the same transaction witness.
        // Balanced but incorrectly distributed sub-vectors must not pass.
        if proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == fa_model::entry::PROPORTIONAL_POST_EXTENSION)
        {
            let arithmetic = asupersync::Cx::detached_cancel_context();
            let mut budget = fa_money::ArithmeticBudget::new(
                &arithmetic,
                fa_money::BudgetLimits::uniform(10_000_000, 0),
                fa_money::proportional_post::MAX_PROPORTIONAL_POST_RATE_BYTES,
            );
            if let Err(refusal) = crate::proportional::verify_proportional_post(
                &mut budget,
                &spec,
                &book.units,
                &pending_entry.proposal,
                proposal,
            ) {
                txn.abort();
                return Ok(Err(refusal));
            }
            ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        }
        hold = Some(pending_entry.proposal.clone());
        hold_seq = Some(row.created_at);
        if let Disposition::Posts { source_ordinals } = disposition {
            for (i, (leg, ordinal)) in proposal.legs.iter().zip(source_ordinals).enumerate() {
                let Some(src) = pending_entry.proposal.legs.get(usize::from(*ordinal)) else {
                    txn.abort();
                    return Ok(Err(Refusal::new(
                        code::RESOLUTION_SHAPE,
                        exit::REFUSAL,
                        format!(
                            "leg {i} names pending leg {ordinal}, but the pending entry has {} legs",
                            pending_entry.proposal.legs.len()
                        ),
                        "plan §5.4 (source_ordinals index the pending entry's legs)",
                        "fa entry show <pending vid> and map each posted leg to one of its legs",
                    )));
                };
                if src.account_ref != leg.account_ref
                    || src.amount.unit != leg.amount.unit
                    || src.side != leg.side
                    || src.dimension_set != leg.dimension_set
                {
                    txn.abort();
                    return Ok(Err(Refusal::new(
                        code::RESOLUTION_SHAPE,
                        exit::REFUSAL,
                        format!(
                            "leg {i} is not drawn from pending leg {ordinal}: a posted leg keeps its source's account, unit, side, and dimensions"
                        ),
                        "plan §5.4 (per-leg balanced sub-vector)",
                        "post the same account, unit, and side as the pending leg; a different posting is a Voids plus a new Original",
                    )));
                }
                if leg.amount.mantissa <= 0 || leg.amount.mantissa > src.amount.mantissa {
                    txn.abort();
                    let reserved = shown(book, src.amount.unit, src.amount.mantissa);
                    return Ok(Err(Refusal::new(
                        code::RESOLUTION_SHAPE,
                        exit::REFUSAL,
                        format!(
                            "leg {i} posts {} but pending leg {ordinal} reserved {} (0 < posted ≤ reserved)",
                            leg.amount.mantissa, src.amount.mantissa
                        ),
                        "plan §5.4 (each posted mantissa ≤ its pending mantissa)",
                        "post at most the reserved amount; the remainder is released automatically",
                    )
                    .at("leg", i)
                    .at("reserved", reserved.clone())
                    .or_field_change("amount", vec![reserved])));
                }
            }
        }
    }

    // 7e. Timing (plan §5.4, §7.1a). A timed hold anchors on the latest
    //     committed tick, read here as a point witness: a tick that commits
    //     first is a first-committer-wins conflict, so the anchor is the
    //     latest tick of the strictly preceding prefix. A Posts resolution is
    //     admissible only while no committed tick has reached its hold's
    //     deadline — a tick committed after this witness conflicts, and the
    //     re-plan refuses. Voids keeps the identity race with the sweep.
    let posts_timed = match (&resolution, &hold, hold_seq) {
        (Some((_, Disposition::Posts { .. })), Some(h), Some(seq)) => match &h.pending {
            Some(Pending {
                timeout_ns: Some(t),
                ..
            }) => Some((seq, *t)),
            _ => None,
        },
        _ => None,
    };
    if timeout.is_some() || posts_timed.is_some() {
        let (_, latest) = sweep::tick_witness(&txn, db)?;
        let corroborated = sweep::latest_corroborated_tick(db, None)?;
        if let Some(t) = timeout {
            let Some(anchor) = corroborated.or(latest) else {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::TICK_MISSING,
                    exit::REFUSAL,
                    "a timed Pending anchors on a committed TimeEvidence tick, and this book has none",
                    "plan §5.4 (anchor = the latest tick in a strictly preceding committed prefix)",
                    "journal a tick first (the daemon's time evidence), then post the hold; or post it without timeout_ns",
                )));
            };
            if anchor.observed_utc_ns.checked_add(t).is_none() {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::DEADLINE_OVERFLOW,
                    exit::REFUSAL,
                    format!(
                        "the deadline {} ns + {t} ns leaves u64",
                        anchor.observed_utc_ns
                    ),
                    "plan §5.4 (deadline = anchor + timeout_ns, checked)",
                    format!(
                        "use a timeout_ns of at most {} ns",
                        u64::MAX - anchor.observed_utc_ns
                    ),
                )));
            }
        }
        if let Some((seq, t)) = posts_timed {
            let deadline = sweep::deadline(db, seq, t)?;
            if let Some(now) = corroborated
                && now.observed_utc_ns >= deadline
            {
                txn.abort();
                let target = resolution.as_ref().map_or(0, |(r, _)| r.vid.0);
                return Ok(Err(Refusal::new(
                    code::HOLD_DUE,
                    exit::REFUSAL,
                    format!(
                        "pending entry {target:032x} is due: tick {} ns has reached its deadline {deadline} ns",
                        now.observed_utc_ns
                    ),
                    "plan §5.4 (a manual Posts is admissible only while no committed tick has observed_utc_ns ≥ deadline)",
                    "release it with Resolution(Voids) or let the expiry sweep expire it, then post the amount as a new entry",
                )));
            }
        }
    }

    // 7d. Reserved availability, budget caps, and balancing (plan §5.4–5.5,
    //     interim R-ESC): `limit::judge` reads every limit cell the entry
    //     moves through this transaction (point witnesses, bound to their
    //     account and period), resolves a balancing request's legs from its
    //     leg's cell, and applies the law; the moves are staged as
    //     compare-and-sets on each cell's generation (step 8). Migration
    //     chunks have no cell effects until their run's atomic Finalize.
    let judged = match limit::judge(
        &txn,
        db,
        book,
        &accounts,
        proposal,
        &period.code,
        hold.as_ref(),
    )? {
        Ok(judged) => judged,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };

    // 8. Seal and stage: Entry + Legs + edges, one commit.
    // A balancing request records the legs that moved (step 7d).
    let mut sealed = req.proposal.clone();
    if let Some(legs) = &judged.resolved_legs {
        sealed.legs.clone_from(legs);
        sealed.unit_totals = EntryPayload::fold_unit_totals(&sealed.legs)
            .map_err(|e| KernelError::Corrupt(format!("balancing unit totals: {e:?}")))?;
        if let Err(refusal) = policy::authorize_entry_approvals(
            &txn,
            db,
            book,
            &req.approvals,
            &sealed,
            epoch,
            &sod_key,
            matrix_approvals,
            preparer,
        )? {
            txn.abort();
            return Ok(Err(refusal));
        }
    }
    let evidence = match evidence {
        Some(evidence) => evidence,
        None => match resolve_evidence(&txn, db, evidence_policy, &sealed)? {
            Ok(evidence) => evidence,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        },
    };
    let entry: Entry = sealed.seal(req.approvals.clone(), req.plan_certificate)?;
    // Reservations and staged migration chunks do not change posted cash.
    // Resolution(Posts) is checked when it posts; Finalize checks the chunks
    // it actually activates. Voids already has an empty sealed leg vector.
    let posted_legs = if matches!(
        entry.proposal.class,
        EntryClass::PENDING | EntryClass::MIGRATION
    ) {
        &[][..]
    } else {
        entry.proposal.legs.as_slice()
    };
    let reconciliation = match reconciliation_citations(
        &txn,
        db,
        ctx,
        book,
        &req.capability,
        entry.proposal.effective_date,
        posted_legs,
        reconciliation,
    )? {
        Ok(citations) => citations,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    let usage = match crate::usage::judge(&txn, db, ctx, book, &req.capability, &entry, evid)? {
        Ok(usage) => usage,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    let mut has_leg = WriteBatch::new(relation::HAS_LEG);
    let mut in_period = WriteBatch::new(relation::IN_PERIOD);
    let mirrors = crate::entry_storage::stored_mirrors(&entry)?;
    template_tracker.create_vertex(relation::HAS_LEG, evid, 1, &mirrors);
    has_leg.create_vertex(evid, vec![label::ENTRY], mirrors);
    crate::entry_storage::stage(&ctx.query(), &mut has_leg, &entry, evid)?;
    template_tracker.record_object_stage(relation::HAS_LEG, &entry.encode()?);
    crate::asset_cost::stage_post(
        &txn,
        db,
        book,
        &entry,
        evid,
        &mut has_leg,
        &mut template_tracker,
    )?;
    if let Some(basis) = &external_subledger {
        template_tracker.record_external_subledger(relation::HAS_LEG, basis);
        crate::external_subledger::stage(&mut has_leg, basis, entry.entry_ref(evid))?;
    }
    template_tracker.record_entry_outcome_claim(relation::HAS_LEG, &entry.proposal);
    let outcome_digest = crate::outcome::stage_entry(&mut has_leg, &entry, evid)?;
    template_tracker.record_legs(evid, &entry, book)?;
    let leg_edges = crate::projections::stage_legs(&mut has_leg, evid, &entry, book)?;
    template_tracker.add_edge(relation::IN_PERIOD, &[]);
    in_period.add_edge(edge_id(relation::IN_PERIOD, evid, pvid), evid, pvid, vec![]);
    for m in &judged.moves {
        template_tracker.record_limit_cell_move(relation::HAS_LEG, m.cell, &m.before, &m.after)?;
        m.before.stage(&m.after, m.cell, &mut has_leg)?;
    }
    if let Some(usage) = &usage {
        usage.record_template_bytes(&mut template_tracker)?;
    }
    let usage_edges = usage
        .as_ref()
        .map(|usage| usage.stage(&mut has_leg))
        .transpose()?;
    // 8'. Scheduled reversals (plan §7.6): an entry that requests one gets
    //     its schedule in this commit; a manual Reversal of a scheduled
    //     target takes the reversal identity first and journals the
    //     schedule's cancellation here, so the schedule never fires.
    if let Some((reverse_on, reverse_period)) = &scheduled {
        schedule::stage_schedule(
            &mut has_leg,
            &mut template_tracker,
            entry.entry_ref(evid),
            *reverse_on,
            reverse_period,
        )?;
    }
    let mut cancelled_schedule = None;
    if let Some(target) = reversal_target {
        match schedule::cancellation(
            &txn,
            db,
            book,
            &mut has_leg,
            &mut template_tracker,
            target.vid,
            &entry.proposal,
            evid,
            preparer,
            epoch,
        )? {
            Ok(c) => cancelled_schedule = c,
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        }
    }
    let mut batches = vec![has_leg, in_period];
    batches.extend(leg_edges);
    if let Some(edges) = usage_edges {
        batches.extend(edges);
    }
    if let Some(run_vid) = migration_run {
        template_tracker.add_edge(relation::IN_MIGRATION_RUN, &[]);
        let mut in_run = WriteBatch::new(relation::IN_MIGRATION_RUN);
        in_run.add_edge(
            edge_id(relation::IN_MIGRATION_RUN, evid, run_vid),
            evid,
            run_vid,
            vec![],
        );
        batches.push(in_run);
    }
    if let Some(target) = reversal_target
        .or(replacement_target)
        .or(reclass_target)
        .or(revision_target)
    {
        template_tracker.add_edge(relation::SUPERSEDES, &[]);
        let mut supersedes = WriteBatch::new(relation::SUPERSEDES);
        supersedes.add_edge(
            edge_id(relation::SUPERSEDES, evid, target.vid),
            evid,
            target.vid,
            vec![],
        );
        batches.push(supersedes);
    }
    if let Some((target, disposition)) = &resolution {
        let tag = match disposition {
            Disposition::Posts { .. } => 0,
            Disposition::Voids => 1,
            Disposition::Expires { .. } => 2,
        };
        let props = vec![(property::DISPOSITION, CanonicalScalar::Int(tag))];
        template_tracker.add_edge(relation::RESOLVES, &props);
        let mut resolves = WriteBatch::new(relation::RESOLVES);
        resolves.add_edge(
            edge_id(relation::RESOLVES, evid, target.vid),
            evid,
            target.vid,
            props,
        );
        batches.push(resolves);
    }
    if !applications.is_empty() || !undo.is_empty() {
        let mut settles = WriteBatch::new(relation::SETTLES);
        for (ordinal, target_leg, amount) in &applications {
            let src = leg_vid(evid, *ordinal);
            let props = vec![(
                property::AMOUNT_BYTES,
                mantissa_scalar("settles.amount", *amount)?,
            )];
            template_tracker.add_edge(relation::SETTLES, &props);
            settles.add_edge(
                edge_id(relation::SETTLES, src, *target_leg),
                src,
                *target_leg,
                props,
            );
        }
        let mut unsettles = WriteBatch::new(relation::UNSETTLES);
        for (ordinal, target_leg, amount) in &undo {
            let src = leg_vid(evid, *ordinal);
            let props = vec![(
                property::AMOUNT_BYTES,
                mantissa_scalar("unsettles.amount", *amount)?,
            )];
            template_tracker.add_edge(relation::UNSETTLES, &props);
            unsettles.add_edge(
                edge_id(relation::UNSETTLES, src, *target_leg),
                src,
                *target_leg,
                props,
            );
        }
        for (target_leg, (witnessed, delta)) in &applied_delta {
            let next = witnessed
                .checked_add(*delta)
                .filter(|n| *n >= 0)
                .ok_or_else(|| KernelError::Corrupt("applied mirror out of range".into()))?;
            let before_val = mantissa_scalar("applied", *witnessed)?;
            let after_val = mantissa_scalar("applied", next)?;
            template_tracker.set_vertex_property(
                relation::SETTLES,
                *target_leg,
                property::APPLIED,
                Some(before_val.clone()),
                Some(after_val.clone()),
            );
            settles.compare_and_set_vertex_property(
                *target_leg,
                property::APPLIED,
                Some(before_val),
                after_val,
                WriteMismatchPolicy::AbortWrite,
            );
        }
        batches.push(settles);
        batches.push(unsettles);
    }
    if let Some((ev_vid, _)) = cited_event {
        template_tracker.add_edge(relation::DERIVED_FROM, &[]);
        let mut derived_from = WriteBatch::new(relation::DERIVED_FROM);
        derived_from.add_edge(
            edge_id(relation::DERIVED_FROM, evid, ev_vid),
            evid,
            ev_vid,
            vec![],
        );
        batches.push(derived_from);
    }
    // Canon lineage (plan §4.1 GENERATED_BY): a rule-derived entry -> the
    // RuleVersion that derived it, beside its DERIVED_FROM to the event.
    if let EntryOrigin::Rule {
        rule_version_oid, ..
    } = &entry.proposal.origin
    {
        let version = fa_model::rule_version_vid(book.book_id, &rule_version_oid.0);
        template_tracker.add_edge(relation::GENERATED_BY, &[]);
        let mut generated_by = WriteBatch::new(relation::GENERATED_BY);
        generated_by.add_edge(
            edge_id(relation::GENERATED_BY, evid, version),
            evid,
            version,
            vec![],
        );
        batches.push(generated_by);
    }
    for _ in &evidence.documents {
        template_tracker.add_edge(relation::EVIDENCED_BY, &[]);
    }
    if evidence.manual_assertion.is_some() {
        template_tracker.add_edge(relation::ATTESTS, &[]);
    }
    batches.extend(evidence_edges(evid, &evidence));
    if let Some(review) = external_review {
        template_tracker.add_edge(relation::REVIEWED_BY, &[]);
        batches.push(crate::external_subledger::review_edge(evid, review));
    }
    for _ in &reconciliation {
        template_tracker.add_edge(relation::CITES, &[]);
    }
    batches.extend(reconciliation_edges(evid, &reconciliation));
    batches.retain(|b| !b.is_empty());
    txn.write_ordered(db, batches)?;

    let mut effect_hasher = fgdb_crypto::Hasher::new();
    effect_hasher.update(b"fa:post-effects:v1");
    effect_hasher.update(&book.book_id.0);
    effect_hasher.update(&evid.0.to_le_bytes());
    effect_hasher.update(&pvid.0.to_le_bytes());
    let entry_bytes = entry.encode()?;
    effect_hasher.update(&(entry_bytes.len() as u64).to_le_bytes());
    effect_hasher.update(&entry_bytes);
    if let (Some(basis), Some(review)) = (&external_subledger, external_review) {
        effect_hasher.update(b"fa:external-subledger-effects:v1");
        effect_hasher.update(&basis.identity().0.to_le_bytes());
        effect_hasher.update(&review.attestation.0.to_le_bytes());
        effect_hasher.update(&review.reviewer.0.to_le_bytes());
    }
    // Existing plans without reconciliation effects preserve their bytes.
    // A new plan binds the exact immutable citations it will publish.
    if !reconciliation.is_empty() {
        effect_hasher.update(b"fa:post-reconciliation-citations:v1");
        effect_hasher.update(&(reconciliation.len() as u64).to_le_bytes());
        for citation in &reconciliation {
            effect_hasher.update(&citation.vid.0.to_le_bytes());
            effect_hasher.update(&citation.digest);
        }
    }
    effect_hasher.update(&(judged.moves.len() as u64).to_le_bytes());
    for m in &judged.moves {
        effect_hasher.update(&m.cell.0.to_le_bytes());
        effect_hasher.update(&m.before.debits_posted.to_le_bytes());
        effect_hasher.update(&m.before.credits_posted.to_le_bytes());
        effect_hasher.update(&m.before.debits_pending.to_le_bytes());
        effect_hasher.update(&m.before.credits_pending.to_le_bytes());
        effect_hasher.update(&m.before.generation.to_le_bytes());
        effect_hasher.update(&m.after.debits_posted.to_le_bytes());
        effect_hasher.update(&m.after.credits_posted.to_le_bytes());
        effect_hasher.update(&m.after.debits_pending.to_le_bytes());
        effect_hasher.update(&m.after.credits_pending.to_le_bytes());
        effect_hasher.update(&m.after.generation.to_le_bytes());
    }
    match &scheduled {
        Some((reverse_on, reverse_period)) => {
            effect_hasher.update(&[1]);
            effect_hasher.update(&reverse_on.0.to_le_bytes());
            effect_hasher.update(&(reverse_period.len() as u64).to_le_bytes());
            effect_hasher.update(reverse_period.as_bytes());
        }
        None => {
            effect_hasher.update(&[0]);
        }
    }
    match cancelled_schedule {
        Some(cvid) => {
            effect_hasher.update(&[1]);
            effect_hasher.update(&cvid.0.to_le_bytes());
        }
        None => {
            effect_hasher.update(&[0]);
        }
    }
    match reversal_target.or(replacement_target) {
        Some(target) => {
            effect_hasher.update(&[1]);
            effect_hasher.update(&target.vid.0.to_le_bytes());
            effect_hasher.update(&target.entry_digest);
        }
        None => {
            effect_hasher.update(&[0]);
        }
    }
    match &resolution {
        Some((target, disposition)) => {
            let tag = match disposition {
                Disposition::Posts { .. } => 0_u8,
                Disposition::Voids => 1_u8,
                Disposition::Expires { .. } => 2_u8,
            };
            effect_hasher.update(&[1, tag]);
            effect_hasher.update(&target.vid.0.to_le_bytes());
            effect_hasher.update(&target.entry_digest);
        }
        None => {
            effect_hasher.update(&[0]);
        }
    }
    effect_hasher.update(&(applications.len() as u64).to_le_bytes());
    for (ordinal, target_leg, amount) in &applications {
        effect_hasher.update(&ordinal.to_le_bytes());
        effect_hasher.update(&target_leg.0.to_le_bytes());
        effect_hasher.update(&amount.to_le_bytes());
    }
    effect_hasher.update(&(undo.len() as u64).to_le_bytes());
    for (ordinal, target_leg, amount) in &undo {
        effect_hasher.update(&ordinal.to_le_bytes());
        effect_hasher.update(&target_leg.0.to_le_bytes());
        effect_hasher.update(&amount.to_le_bytes());
    }
    effect_hasher.update(&(applied_delta.len() as u64).to_le_bytes());
    for (target_leg, (witnessed, delta)) in &applied_delta {
        effect_hasher.update(&target_leg.0.to_le_bytes());
        effect_hasher.update(&witnessed.to_le_bytes());
        effect_hasher.update(&delta.to_le_bytes());
    }
    effect_hasher.update(&(evidence.documents.len() as u64).to_le_bytes());
    for doc_vid in &evidence.documents {
        effect_hasher.update(&doc_vid.0.to_le_bytes());
    }
    if let Some(intake) = driver_intake {
        effect_hasher.update(b"fa:post-allocation-driver-intake:v1");
        effect_hasher.update(&intake);
    }
    match evidence.manual_assertion {
        Some(avid) => {
            effect_hasher.update(&[1]);
            effect_hasher.update(&avid.0.to_le_bytes());
        }
        None => {
            effect_hasher.update(&[0]);
        }
    }
    if let Some(usage) = &usage {
        usage.bind_effects(&mut effect_hasher)?;
    }
    if let Some(outcome_digest) = outcome_digest {
        effect_hasher.update(b"fa:post-intent-outcome:v1");
        effect_hasher.update(&outcome_digest);
    }
    let effects_digest = effect_hasher.finalize().0;

    if let Admission::Recurring(token) = admission {
        crate::recurring::stage_progress(&mut txn, db, &mut template_tracker, token, evid)?;
    }
    let append_only = !had_carried
        && driver_intake.is_none()
        && paired_reversal.is_none()
        && judged.moves.is_empty()
        && usage.is_none()
        && applications.is_empty()
        && undo.is_empty()
        && cancelled_schedule.is_none()
        && !matches!(admission, Admission::Recurring(_));
    Ok(Ok(PostPreparation::Ready(Box::new(PreparedPost {
        txn,
        request: req,
        entry_ref: entry.entry_ref(evid),
        entry,
        period_vertex: period_vid(&book.calendar.id, &period.code),
        valuation_ancestors,
        foreign_application_chain,
        period: period.code,
        security_policy_epoch: epoch,
        effects_digest,
        identity,
        seal_key: book.seal_key.clone(),
        paired_reversal,
        template_tracker,
        append_only,
        planning,
        settlement_work,
    }))))
}

/// Plan §7.3: a post whose commit lost first-committer-wins because its
/// period's state moved after `basis` (a close, lock or reopen won) is
/// told so, read after the loss: the state it was planned under, the
/// state now, and the PeriodControl entry that moved it. `None` when the
/// state did not move: another witness lost, and the generic conflict
/// stands.
fn period_state_changed<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    period_vertex: VId,
    period: &str,
    basis: CommitSeq,
) -> Result<Option<Refusal>, KernelError> {
    let was = db
        .vertex_at(period_vertex, basis)?
        .and_then(|row| state_from_scalar(prop(&row, property::STATE)));
    let now = db
        .vertex(period_vertex)?
        .and_then(|row| state_from_scalar(prop(&row, property::STATE)));
    let (Some(was), Some(now)) = (was, now) else {
        return Ok(None);
    };
    if was == now {
        return Ok(None);
    }
    // The control entry that moved it: the latest PeriodControl entry in
    // the period recorded after the basis.
    let mut control: Option<(CommitSeq, VId)> = None;
    for vid in db.in_neighbours(period_vertex, relation::IN_PERIOD)? {
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if row.created_at <= basis || !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let (recorded, at) = checked_entry(db, &row)?;
        if recorded.proposal.class == EntryClass::PERIOD_CONTROL
            && control.is_none_or(|(latest, _)| at > latest)
        {
            control = Some((at, vid));
        }
    }
    let control = control.map_or_else(
        || "not found".to_string(),
        |(_, vid)| format!("{:032x}", vid.0),
    );
    Ok(Some(Refusal::new(
        code::PERIOD_STATE_CHANGED,
        exit::CONFLICT,
        format!(
            "PeriodStateChanged: period {period} was {} when this post was planned at {} and is now {}; control entry {control} moved it",
            was.name(),
            basis.0,
            now.name()
        ),
        "plan §7.3 (the period's state is a point witness; a post racing a close, lock or reopen loses first-committer-wins)",
        format!(
            "read the period with `fa explain period {period} --json`; if {} still admits this class, re-plan and retry; otherwise post with the class and capability the period law names",
            now.name()
        ),
    )))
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

/// Every committed entry in `book` that supersedes `vid`, in recorded order,
/// returned as [`fa_model::Supersession`] rows whose `target` names the
/// superseding entry (`evid`).
pub fn superseded_by<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
) -> Result<Vec<fa_model::Supersession>, KernelError> {
    let mut rows = Vec::new();
    for evid in db.in_neighbours(vid, relation::SUPERSEDES)? {
        let Some((entry, seq)) = read_entry(db, evid)? else {
            continue;
        };
        if entry.proposal.book_id != book.book_id {
            continue;
        }
        for link in &entry.proposal.supersession {
            if link.target.vid == vid {
                rows.push((
                    seq,
                    evid,
                    fa_model::Supersession {
                        kind: link.kind,
                        target: entry.entry_ref(evid),
                        reason_code: link.reason_code,
                    },
                ));
            }
        }
    }
    rows.sort_by_key(|(seq, evid, link)| (*seq, *evid, link.kind as u8, link.reason_code));
    Ok(rows.into_iter().map(|(_, _, link)| link).collect())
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

fn checked_entry_staged_counted<V: asupersync::fs::Vfs + Clone>(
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

/// The exact monetary negation includes the inherited functional valuation.
/// Every rate used by that valuation retains its original evidence commitment;
/// additional supporting evidence may be cited without changing the quote.
pub(crate) fn exact_side_swap(original: &EntryPayload, reversal: &EntryPayload) -> bool {
    !original.legs.is_empty()
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::APPLICATION_TERMS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::APPLICATION_TERMS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::ASSET_CHARGE_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::ASSET_CHARGE_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::LOT_DISPOSAL_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::LOT_DISPOSAL_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
        && original.base_totals == reversal.base_totals
        && original.base_totals.as_ref().is_none_or(|totals| {
            totals.rate_doc_oids.iter().all(|oid| {
                original
                    .evidence
                    .iter()
                    .find(|evidence| {
                        evidence.document_oid == *oid
                            && evidence.role == crate::fx::RATE_EVIDENCE_ROLE
                    })
                    .is_some_and(|evidence| reversal.evidence.contains(evidence))
            })
        })
        && original.legs.len() == reversal.legs.len()
        && original.legs.iter().zip(&reversal.legs).all(|(o, r)| {
            o.account_ref == r.account_ref
                && o.amount == r.amount
                && o.base_amount == r.base_amount
                && o.dimension_set == r.dimension_set
                && matches!(
                    (o.side, r.side),
                    (Side::Debit, Side::Credit) | (Side::Credit, Side::Debit)
                )
        })
}

fn reversal_shape(target: VId) -> Refusal {
    Refusal::new(
        code::REVERSAL_SHAPE,
        exit::REFUSAL,
        format!(
            "the legs are not the exact side-swap of entry {:032x}",
            target.0
        ),
        "plan §4.4, §8.2 (a reversal preserves the original valuation, never reprices it)",
        "post the same accounts, native amounts and retained functional valuations in the same order with debit and credit exchanged; preserve the original typed application terms, FX law, Rate evidence commitments and residual; a different correction is a Replacement",
    )
}

/// An inherited FX valuation is priced at its original source coordinate,
/// never at a reversal's date. Walk actual transaction-witnessed ancestors so
/// a reversal of a reversal keeps the same origin. No caller supplies this
/// context, and every intermediate entry must preserve the exact valuation.
fn reversal_fx_origin<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    target: EntryRef,
) -> Outcome<(EntryPayload, fa_time::PeriodDef, Vec<VertexRow>)> {
    let mut child = proposal.clone();
    let mut handle = target;
    let mut first = true;
    let mut seen = BTreeSet::new();
    let mut ancestors = Vec::new();
    loop {
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        if !seen.insert(handle.vid) {
            return Err(KernelError::Corrupt(format!(
                "FX reversal ancestry of {:032x} cycles",
                target.vid.0,
            )));
        }
        let row = match txn.vertex(db, handle.vid)? {
            Some(row) if row.labels.contains(&label::ENTRY) => row,
            _ if first => return Ok(Err(no_reversal_target(handle.vid))),
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "FX reversal ancestry names a missing entry {:032x}",
                    handle.vid.0,
                )));
            }
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        if entry.entry_digest != handle.entry_digest
            || entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != proposal.branch_id
        {
            if first {
                return Ok(Err(Refusal::new(
                    code::REVERSAL_TARGET,
                    exit::REFUSAL,
                    "the reversal handle does not bind an entry of this book and branch",
                    "plan §4.9 / §8.2 (self-verifying EntryRef lineage)",
                    "read the target again and retain its exact EntryRef",
                )));
            }
            return Err(KernelError::Corrupt(format!(
                "FX reversal ancestry does not bind entry {:032x}",
                handle.vid.0,
            )));
        }
        if !exact_side_swap(&entry.proposal, &child) {
            if first {
                return Ok(Err(reversal_shape(handle.vid)));
            }
            return Err(KernelError::Corrupt(format!(
                "a retained FX reversal is not the exact valuation-preserving side-swap of entry {:032x}",
                handle.vid.0,
            )));
        }
        ancestors.push(row);
        if entry.proposal.class != EntryClass::REVERSAL {
            let origin = entry.proposal;
            // Period boundaries come from the immutable calendar declaration,
            // not a source period's mutable state or date mirrors. Witness
            // that canonical declaration while preserving the current-period
            // checks above: a historical valuation remains reversible after
            // its source period closes.
            let declared =
                match txn.vertex_property(db, crate::rows::book_root(), property::FA_PAYLOAD)? {
                    Some(CanonicalScalar::Bytes(payload)) => {
                        crate::genesis::BookSpec::decode(payload.as_slice())?
                    }
                    other => {
                        return Err(KernelError::Corrupt(format!(
                            "FX valuation origin has no canonical book declaration: {other:?}",
                        )));
                    }
                };
            if declared.book_id != book.book_id || declared.calendar != book.calendar {
                return Err(KernelError::Corrupt(
                    "the FX valuation origin's calendar disagrees with the retained book declaration"
                        .into(),
                ));
            }
            if origin
                .effective_period
                .as_ref()
                .is_some_and(|period| period.calendar != book.calendar.id)
            {
                return Err(KernelError::Corrupt(
                    "the FX valuation origin names a different fiscal calendar".into(),
                ));
            }
            let year = declared.calendar.fiscal_year_of(origin.effective_date)?;
            let periods = declared.calendar.periods_for_year(year)?;
            let period = resolve_period(
                &periods,
                origin.effective_date,
                origin
                    .effective_period
                    .as_ref()
                    .map(|period| period.code.as_str()),
            )
            .map_err(|error| {
                KernelError::Corrupt(format!(
                    "the FX valuation origin has no fiscal period: {error:?}",
                ))
            })?
            .clone();
            return Ok(Ok((origin, period, ancestors)));
        }
        let next = match entry.proposal.supersession.as_slice() {
            [parent] if parent.kind == SupersessionKind::Reverses => parent.target,
            _ => {
                return Err(KernelError::Corrupt(
                    "a retained FX reversal does not name exactly one Reverses target".into(),
                ));
            }
        };
        child = entry.proposal;
        handle = next;
        first = false;
    }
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
    match prop(row, property::FA_EFFECTIVE_DAY) {
        Some(CanonicalScalar::Int(d)) if *d == i64::from(entry.proposal.effective_date.0) => {}
        other => return Err(drift(format!("the _fa_effective_day mirror {other:?}"))),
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

/// Post a paired `(Reversal, Replacement)` batch atomically in a single substrate
/// transaction (`FA-INV-08.replacement-paired`, plan §8.2; bead `fa-oz3`).
///
/// Both entries must cite the exact same target `T` (`reversal_req` via
/// `SupersessionKind::Reverses`, `replacement_req` via `SupersessionKind::Replaces`),
/// pass `fa_palimpsest::validate_replacement_pair`, and pass all capability,
/// period-law, leaf-only, unit-policy, balance-law, and evidence-minimum gates.
/// Either both entries commit at the same `CommitSeq`, or neither commits.
/// A resident owner may carry its verified committed history across calls;
/// `None` starts from the literal history and retains no state for the caller.
pub async fn post_replacement_pair<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    mut carried: Option<&mut CarriedHistory>,
) -> Outcome<(Posted, Posted)> {
    for request in [&reversal_req, &replacement_req] {
        if let Err(refusal) = authorize_request(db, book, request, Admission::Commit)? {
            return Ok(Err(refusal));
        }
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let (prior, prepared) = match prepare_replacement_pair(
        db,
        ctx,
        book,
        reversal_req,
        replacement_req,
        false,
        carried.as_deref_mut(),
    )? {
        Ok(pair) => pair,
        Err(refusal) => return Ok(Err(refusal)),
    };
    match prepared {
        PostPreparation::AlreadyRecorded(replacement) => {
            let reversal = prior.ok_or_else(|| {
                KernelError::Corrupt(
                    "recorded replacement without a recorded paired reversal".into(),
                )
            })?;
            Ok(Ok((reversal, replacement)))
        }
        PostPreparation::Ready(prepared) => {
            let member = prepared.paired_reversal.clone().ok_or_else(|| {
                KernelError::Corrupt("replacement has no staged paired reversal".into())
            })?;
            match prepared
                .commit_in(db, ctx, None, carried.map(|history| &mut history.capacity))
                .await?
            {
                Err(refusal) => Ok(Err(refusal)),
                Ok(replacement @ Posted::Committed { .. }) => Ok(Ok((
                    Posted::Committed {
                        entry_ref: member.entry_ref,
                        recorded_at: replacement.recorded_at(),
                        period: member.period,
                    },
                    replacement,
                ))),
                Ok(Posted::AlreadyRecorded { .. }) => Err(KernelError::Corrupt(
                    "a raced pair must be retried as a complete pair".into(),
                )),
            }
        }
    }
}

fn reclassification_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::RECLASSIFICATION_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2 (Reclassifies: a positive part of the target's legs moves to another account or dimension, preserving the released amount separately for each unit and original side; net effect is target plus the delta)",
        "name one live committed target with supersession = [{ target: <EntryRef>, kind: Reclassifies, reason_code }], move out of its legs at most what earlier reclassifications left, and deliver exactly those amounts to new accounts or dimensions in the same unit and original side; omit unrelated balanced pairs: `fa reclass <target> --from <account> --to <account> --amount \"<amount>\" --reason <name>`",
    )
}

/// Whether committed entry `vid` stands inside `txn`: no Reversal of it that
/// itself stands supersedes it (a reversed reversal revives its target).
/// Every read is through `txn`, so the SUPERSEDES in-edges are adjacency
/// witnesses and a reversal committed concurrently conflicts.
fn entry_stands<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    vid: VId,
    path: &mut BTreeSet<VId>,
) -> Result<bool, KernelError> {
    if !path.insert(vid) {
        return Err(KernelError::Corrupt(format!(
            "the supersession lineage of {:032x} cycles",
            vid.0
        )));
    }
    let mut stands = true;
    for evid in txn.in_neighbours(db, vid, relation::SUPERSEDES)? {
        let Some(row) = txn.vertex(db, evid)? else {
            continue;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        let reverses = entry.proposal.class == EntryClass::REVERSAL
            && entry
                .proposal
                .supersession
                .iter()
                .any(|s| s.kind == SupersessionKind::Reverses && s.target.vid == vid);
        if reverses && entry_stands(txn, db, evid, path)? {
            stands = false;
            break;
        }
    }
    path.remove(&vid);
    Ok(stands)
}

/// Walk `target_vid`'s additive/partial supersession ancestors (`Reclassifies`,
/// `Revises`, `Restates`) inside `txn` and verify via `fa_palimpsest` that
/// neither `target_vid` nor any ancestor in that chain stands reversed.
fn unreversed_ancestry_stands<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    target_vid: VId,
) -> Result<Result<(), VId>, KernelError> {
    let mut nodes = BTreeMap::new();
    let mut reversed_targets = BTreeSet::new();
    let mut cursor = Some(target_vid);
    let mut seen = BTreeSet::new();
    while let Some(vid) = cursor {
        if !seen.insert(vid) {
            return Err(KernelError::Corrupt(format!(
                "the supersession lineage of {:032x} cycles",
                vid.0
            )));
        }
        let Some(row) = txn.vertex(db, vid)? else {
            break;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        if !entry_stands(txn, db, vid, &mut BTreeSet::new())? {
            reversed_targets.insert(vid);
        }
        let parent = entry.proposal.supersession.iter().find_map(|s| {
            matches!(
                s.kind,
                SupersessionKind::Reclassifies
                    | SupersessionKind::Revises
                    | SupersessionKind::Restates
            )
            .then_some(s.target.vid)
        });
        nodes.insert(
            vid,
            fa_palimpsest::SupersessionNode {
                vid,
                class: entry.proposal.class,
                supersedes: parent,
            },
        );
        cursor = parent;
    }
    Ok(fa_palimpsest::validate_unreversed_ancestry(
        &nodes,
        &reversed_targets,
        target_vid,
    ))
}

/// A Reclassification of `target` (plan §8.2) against what its earlier live
/// reclassifications left, every read through `txn`.
fn reclassification_admissible<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    base_unit: fa_money::UnitId,
    target: EntryRef,
    proposal: &EntryPayload,
) -> Outcome<()> {
    if let Err(refusal) = crate::fx::admit_fresh_reclassification(proposal, base_unit, &book.units)
    {
        return Ok(Err(refusal));
    }
    let Some(row) = txn.vertex(db, target.vid)? else {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} is not a committed entry of this book",
            target.vid.0
        ))));
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} is not a committed entry of this book",
            target.vid.0
        ))));
    }
    let (original, _) = checked_entry_staged(txn, db, &row)?;
    if original.entry_digest != target.entry_digest
        || original.proposal.book_id != book.book_id
        || original.proposal.branch_id != proposal.branch_id
    {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} does not carry the cited digest on this book and branch; cite the committed entry's EntryRef",
            target.vid.0
        ))));
    }
    if let Err(reversed_vid) = unreversed_ancestry_stands(txn, db, target.vid)? {
        let detail = if reversed_vid == target.vid {
            format!(
                "the Reclassification's target {:032x} is reversed: a reversed entry leaves nothing to reclassify",
                target.vid.0
            )
        } else {
            format!(
                "the Reclassification's target {:032x} has reversed supersession ancestor {:032x}: an adjustment whose base entry was reversed leaves nothing to reclassify",
                target.vid.0, reversed_vid.0
            )
        };
        return Ok(Err(reclassification_shape(detail)));
    }
    let mut prior = Vec::new();
    for evid in txn.in_neighbours(db, target.vid, relation::SUPERSEDES)? {
        let Some(row) = txn.vertex(db, evid)? else {
            continue;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        let reclassifies =
            entry.proposal.class == EntryClass::RECLASSIFICATION
                && entry.proposal.supersession.iter().any(|s| {
                    s.kind == SupersessionKind::Reclassifies && s.target.vid == target.vid
                });
        if reclassifies && entry_stands(txn, db, evid, &mut BTreeSet::new())? {
            prior.push(entry.proposal);
        }
    }
    let prior: Vec<&EntryPayload> = prior.iter().collect();
    let remaining =
        match fa_palimpsest::remaining_after_reclassifications(&original.proposal, &prior) {
            Ok(remaining) => remaining,
            Err(e) => return Ok(Err(reclassification_shape(e.to_string()))),
        };
    match fa_palimpsest::validate_reclassification(&remaining, target, proposal) {
        Ok(()) => Ok(Ok(())),
        Err(e) => {
            let mut r =
                reclassification_shape(e.to_string()).at("entry", format!("{:032x}", target.vid.0));
            let mut caps = Vec::new();
            for rleg in &proposal.legs {
                let opposite = match rleg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
                let avail: i128 = remaining
                    .legs
                    .iter()
                    .filter(|t| {
                        t.account_ref == rleg.account_ref
                            && t.amount.unit == rleg.amount.unit
                            && t.side == opposite
                            && t.dimension_set == rleg.dimension_set
                    })
                    .map(|t| t.amount.mantissa)
                    .sum();
                if avail > 0 && rleg.amount.mantissa > avail {
                    let s = shown(book, rleg.amount.unit, avail);
                    if !caps.contains(&s) {
                        caps.push(s);
                    }
                }
            }
            if let Some(first) = caps.first().cloned() {
                r = r.at("remaining", first).or_field_change("amount", caps);
            }
            Ok(Err(r))
        }
    }
}

fn revision_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::REVISION_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2 (Revises: an immaterial prior-period correction inside an Approved Revision case; net effect is the target plus the revision's delta legs)",
        "plan the revision in the case's scenario with class Revision and supersession = [{ target: <EntryRef of a standing posting>, kind: Revises, reason_code }], then rehearse, approve and post the case: `fa case post <case>`",
    )
}

fn restatement_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::RESTATEMENT_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2, §8.3 (Restates: a material correction of a Closed or Locked period inside an Approved Restatement or PolicyChangeRetrospective case; net effect is the target plus the restatement's delta legs)",
        "plan the restatement in the case's scenario with class Restatement and supersession = [{ target: <EntryRef of a standing posting>, kind: Restates, reason_code }], then rehearse, approve and post the case: `fa case post <case>`",
    )
}

/// The shape refusal of a delta-law class: Revision or Restatement.
fn delta_shape(class: EntryClass, message: impl Into<String>) -> Refusal {
    if class == EntryClass::RESTATEMENT {
        restatement_shape(message)
    } else {
        revision_shape(message)
    }
}

/// A Revision's or Restatement's target (plan §8.2, `Revises` /
/// `Restates`): a committed entry of this book and branch with the cited
/// digest, a posting (legs, no control payload), and standing (no standing
/// Reversal supersedes it).
fn revision_admissible<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    target: EntryRef,
    proposal: &EntryPayload,
) -> Outcome<()> {
    let class = proposal.class.name().unwrap_or("?");
    let shape = |message: String| delta_shape(proposal.class, message);
    let at = format!("{:032x}", target.vid.0);
    let Some(row) = txn.vertex(db, target.vid)? else {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is not a committed entry of this book"
        ))
        .at("target", at)));
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is not a committed entry of this book"
        ))
        .at("target", at)));
    }
    let (original, _) = checked_entry_staged(txn, db, &row)?;
    if original.entry_digest != target.entry_digest
        || original.proposal.book_id != book.book_id
        || original.proposal.branch_id != proposal.branch_id
    {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} does not carry the cited digest on this book and branch; cite the committed entry's EntryRef"
        ))
        .at("target", at)));
    }
    if original.proposal.legs.is_empty() || original.proposal.control.is_some() {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is a control record, not a posting: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if original.proposal.class == EntryClass::PENDING {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is a Pending reservation, not a posting: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if original.proposal.class == EntryClass::MIGRATION
        && !crate::migration::visible_in(txn, db, &original, &mut BTreeMap::new())?
    {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is an unfinalized or invisible migration chunk, not a posted entry: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if let Err(reversed_vid) = unreversed_ancestry_stands(txn, db, target.vid)? {
        let detail = if reversed_vid == target.vid {
            format!(
                "the {class}'s target {at} is reversed: a reversed entry has nothing left to correct"
            )
        } else {
            format!(
                "the {class}'s target {at} has reversed supersession ancestor {:032x}: an adjustment whose base entry was reversed has nothing left to correct",
                reversed_vid.0
            )
        };
        return Ok(Err(shape(detail).at("target", at)));
    }
    Ok(Ok(()))
}

fn replacement_shape() -> Refusal {
    Refusal::new(
        code::REVERSAL_SHAPE,
        exit::REFUSAL,
        "an atomic correction requires a Reversal and a Replacement citing the same target in the same book and branch",
        "plan §8.2, FA-INV-08.replacement-paired",
        "provide an exact side-swap Reversal with Reverses and a corrected Replacement with Replaces targeting the same EntryRef",
    )
}

/// Retain both members' original witnesses and effects until one commit.
/// Kept private so a caller cannot append a replacement to an arbitrary
/// prepared operation or mistake a partial retry for a complete pair.
pub(crate) fn prepare_replacement_pair<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    planning: bool,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<(Option<Posted>, PostPreparation)> {
    let admission = if planning {
        Admission::Plan
    } else {
        Admission::Commit
    };
    prepare_replacement_pair_admitted(
        db,
        ctx,
        book,
        reversal_req,
        replacement_req,
        admission,
        carried,
    )
}

/// Private admission tokens authorize draft rehearsal, independent promotion,
/// or an authenticated correction plan without weakening the native pair law.
pub(crate) fn prepare_replacement_pair_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    admission: Admission,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<(Option<Posted>, PostPreparation)> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let reversal = &reversal_req.proposal;
    let replacement = &replacement_req.proposal;
    let shape_matches = match (
        reversal.supersession.as_slice(),
        replacement.supersession.as_slice(),
    ) {
        ([rev], [rep]) => {
            reversal.class == EntryClass::REVERSAL
                && replacement.class == EntryClass::REPLACEMENT
                && rev.kind == SupersessionKind::Reverses
                && rep.kind == SupersessionKind::Replaces
                && rev.target == rep.target
                && reversal.book_id == book.book_id
                && replacement.book_id == book.book_id
                && reversal.branch_id == Id128::TRUNK
                && replacement.branch_id == Id128::TRUNK
        }
        _ => false,
    };
    if !shape_matches {
        return Ok(Err(replacement_shape()));
    }
    // Both capabilities precede the first target lookup, even if the
    // other request would otherwise disclose a more specific refusal.
    for request in [&reversal_req, &replacement_req] {
        if let Err(error) = request.proposal.validate_for_write() {
            return Ok(Err(proposal_write_refusal(
                error,
                "Appendix A fa:entry:v1",
                "fix the named field and resubmit",
            )));
        }
        if let Err(refusal) = authorize_request(db, book, request, admission)? {
            return Ok(Err(refusal));
        }
    }
    let mut fresh = None;
    let (reconciliation, capacity) = match carried {
        Some(carried) => (&mut carried.reconciliation, Some(&mut carried.capacity)),
        None => (&mut fresh, None),
    };
    let retry_request = reversal_req.clone();
    let (prior, basis) = match prepare_post_in(
        db,
        ctx,
        book,
        reversal_req,
        None,
        admission,
        None,
        None,
        reconciliation,
        false,
    )? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(PostPreparation::AlreadyRecorded(posted)) => {
            // prepare_post has already proved proposal equivalence under
            // the principal-gated semantic retry law. The pair also binds
            // the original approvals and plan certificate exactly.
            let row = db.vertex(posted.entry_ref().vid)?.ok_or_else(|| {
                KernelError::Corrupt("recorded paired reversal disappeared".into())
            })?;
            let (recorded, _) = checked_entry(db, &row)?;
            if recorded.approvals != retry_request.approvals
                || recorded.plan_certificate != retry_request.plan_certificate
            {
                return Ok(Err(identity_conflict(
                    Identity::Reversal,
                    posted.entry_ref().vid,
                )));
            }
            (
                Some(posted.clone()),
                ReplacementBasis::Recorded {
                    request: Box::new(retry_request),
                    posted,
                },
            )
        }
        Ok(PostPreparation::Ready(prepared)) => (None, ReplacementBasis::Staged(prepared)),
    };
    let prepared = prepare_post_in(
        db,
        ctx,
        book,
        replacement_req,
        Some(basis),
        admission,
        None,
        None,
        reconciliation,
        false,
    )?;
    if let Ok(PostPreparation::Ready(p)) = &prepared {
        let accounts = crate::register_capacity::accounts(
            std::iter::once(&p.entry.proposal)
                .chain(p.paired_reversal.iter().map(|m| &m.entry.proposal)),
        );
        let staged = p
            .paired_reversal
            .iter()
            .map(|m| m.entry_ref.vid)
            .chain(std::iter::once(p.entry_ref.vid));
        let admitted = match capacity {
            Some(history) => crate::register_capacity::admit_carried(
                &p.txn,
                db,
                ctx,
                book.book_id,
                &accounts,
                staged,
                history,
            )?,
            None => {
                crate::register_capacity::admit(&p.txn, db, ctx, book.book_id, &accounts, staged)?
            }
        };
        if let Err(refusal) = admitted {
            if let Ok(PostPreparation::Ready(p)) = prepared {
                p.abort();
            }
            return Ok(Err(refusal));
        }
    }
    Ok(prepared.map(|prepared| (prior, prepared)))
}

/// Explain the complete `SUPERSEDES` lineage component containing `vid` and its
/// net economic effect under `registries/supersession_kinds.toml` (`fa-oz3`).
pub fn explain_entry_lineage<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    known_at: Option<CommitSeq>,
) -> Result<Option<fa_palimpsest::LineageReport>, KernelError> {
    let seq = match known_at {
        Some(s) => s,
        None => db.frontier()?,
    };
    let mut entries = Vec::new();
    let all_rows = crate::op_witness::vertices_at(db, seq)?;
    let mut migration_runs = BTreeMap::new();
    for row in all_rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, seq)?;
        let created_at = row.created_at;
        if entry.proposal.book_id == book.book_id
            && migration::visible_at(db, &entry, seq, &mut migration_runs)?
        {
            entries.push((row.vid, entry, created_at));
        }
    }
    fa_palimpsest::explain_lineage(&entries, vid, Some(seq))
        .map_err(|e| KernelError::Corrupt(e.to_string()))
}

#[cfg(test)]
mod tests {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::entry::SCHEMA_MINOR;
    use fa_model::{
        Erasable, EvidenceRef, LegPayload, Oid, PeriodRef, SealKey, Supersession, SymbolTable,
    };
    use fa_money::{Amount, UnitRegistry};
    use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use super::*;
    use crate::genesis::{AccountSpec, BookSpec, UnitPolicy};
    use crate::migration::{RunBody, RunControlRequest, RunMode, TrialBalanceLine, open_proposal};

    #[test]
    fn reclassification_and_revision_refuse_non_entry_pending_and_unfinalized_migration_targets() {
        const PREPARER: VId = VId(91);
        const REVIEWER: VId = VId(92);

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [0x31; 32],
            DatabaseSecurityNamespaceId([0x32; 32]),
            [0x33; 32],
        );
        let mut db = runtime
            .block_on(Database::open_memory(&ctx.commit(), keys))
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let symbols = SymbolTable::compiled();
        let opening_date = DateDay::from_ymd(2026, 1, 1).unwrap();
        let go_live_date = DateDay::from_ymd(2026, 3, 1).unwrap();
        let spec = BookSpec {
            book_id: Id128([0x34; 16]),
            name: "post-target-admissibility".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: Some(go_live_date),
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
            seal_key: SealKey([0x35; 32]),
            symbols,
        };
        let cap =
            Capability::embedded(PREPARER, &["post", "schema_change", "close", "migrate"]).unwrap();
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
        let open_leaf =
            |db: &mut Database<_>, code_str: &str, account_type: u8, key: &[u8], nonce: u8| {
                let acc_spec = AccountSpec {
                    code: code_str.into(),
                    name: code_str.into(),
                    account_type,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                };
                runtime
                    .block_on(crate::chart::open_account(
                        db,
                        &ctx,
                        &book,
                        &acc_spec,
                        opening_date,
                        None,
                        PREPARER,
                        day,
                        key,
                        seal(code_str, nonce),
                        &cap,
                    ))
                    .unwrap()
                    .unwrap()
                    .account_vid
            };
        let cash = open_leaf(&mut db, "1000", 1, b"cash", 1);
        let rent = open_leaf(&mut db, "6100", 5, b"rent", 2);
        let misc = open_leaf(&mut db, "6200", 5, b"misc", 3);

        runtime
            .block_on(crate::period_creation::create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                PREPARER,
                seal("create 2026", 4),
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
                PeriodTransition::Open,
                PREPARER,
                1,
                b"open-p03",
                seal("open p03", 5),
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
                    bytes: b"invoice-doc".to_vec(),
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

        let std_legs = vec![
            LegPayload::simple(Side::Debit, rent, Amount::new(usd, 1_000)),
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 1_000)),
        ];
        let mk_entry = |class: EntryClass,
                        legs: Vec<LegPayload>,
                        pending: Option<Pending>,
                        supersession: Vec<Supersession>,
                        key: &[u8],
                        nonce: u8| {
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            EntryPayload {
                schema_minor: SCHEMA_MINOR,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class,
                effective_date: day,
                document_date: None,
                description: seal("post target test", nonce),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([nonce; 32]),
                    intent_kind: 1,
                },
                principal_ref: PREPARER,
                session_ref: None,
                evidence: vec![inv_ref],
                supersession,
                pending,
                external_ids: vec![],
                tags: vec![],
                extensions: vec![],
            }
        };

        // 1. Standing Original entry (positive control).
        let orig = runtime
            .block_on(post(
                &mut db,
                &ctx,
                &book,
                PostRequest {
                    proposal: mk_entry(
                        EntryClass::ORIGINAL,
                        std_legs.clone(),
                        None,
                        vec![],
                        b"orig",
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

        // 2. Pending hold entry (never posts; must be refused by revision_admissible).
        let pending_ref = runtime
            .block_on(post(
                &mut db,
                &ctx,
                &book,
                PostRequest {
                    proposal: mk_entry(
                        EntryClass::PENDING,
                        std_legs.clone(),
                        Some(Pending {
                            timeout_ns: None,
                            resolution_of: None,
                            disposition: None,
                        }),
                        vec![],
                        b"pend",
                        11,
                    ),
                    approvals: vec![],
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
            .entry_ref();

        // 3. Unfinalized Migration chunk (not visible; must be refused by revision_admissible).
        let body = RunBody {
            book_id: book.book_id,
            run_key: "mig-1".into(),
            source_system: "legacy".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: inv.oid,
            opening_date,
            lines: vec![
                TrialBalanceLine {
                    account_code: "1000".into(),
                    unit: usd,
                    mantissa: -1_000,
                },
                TrialBalanceLine {
                    account_code: "6100".into(),
                    unit: usd,
                    mantissa: 1_000,
                },
            ],
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let open_prop = open_proposal(
            &book,
            PREPARER,
            &body,
            vec![inv_ref],
            b"open-mig-1",
            seal("open mig", 12),
        )
        .unwrap();
        let run = runtime
            .block_on(crate::migration::open_run(
                &mut db,
                &ctx,
                &book,
                &body,
                RunControlRequest {
                    proposal: open_prop,
                    capability: cap.clone(),
                    approvals: vec![],
                },
            ))
            .unwrap()
            .unwrap()
            .run;
        let opening_code = book
            .calendar
            .periods_for_year(2026)
            .unwrap()
            .into_iter()
            .find(|p| p.kind == PeriodKind::Opening)
            .unwrap()
            .code;
        let mut mig_prop = mk_entry(EntryClass::MIGRATION, std_legs, None, vec![], b"mig-c1", 13);
        mig_prop.effective_date = opening_date;
        mig_prop.effective_period = Some(PeriodRef {
            calendar: book.calendar.id.clone(),
            code: opening_code,
        });
        mig_prop.origin = EntryOrigin::Migration {
            run_ref: run,
            source_system: "legacy".into(),
            source_id: seal("src-1", 14),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: inv.oid,
        };
        let mig_digest = mig_prop.proposal_digest().unwrap();
        let mig_approvals: Vec<_> = [REVIEWER, VId(3)]
            .into_iter()
            .map(|approver| {
                runtime
                    .block_on(crate::policy::record_approval(
                        &mut db,
                        &ctx,
                        &book,
                        crate::policy::ApprovalRequest {
                            capability: Capability::embedded(approver, &["approve"]).unwrap(),
                            approved_proposal_digest: mig_digest,
                            role: 0,
                        },
                    ))
                    .unwrap()
                    .unwrap()
                    .approval()
            })
            .collect();
        let mig_ref = runtime
            .block_on(post(
                &mut db,
                &ctx,
                &book,
                PostRequest {
                    proposal: mig_prop,
                    approvals: mig_approvals,
                    capability: cap,
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
            .entry_ref();

        let reclass_prop = |target: EntryRef| {
            mk_entry(
                EntryClass::RECLASSIFICATION,
                vec![
                    LegPayload::simple(Side::Debit, misc, Amount::new(usd, 500)),
                    LegPayload::simple(Side::Credit, rent, Amount::new(usd, 500)),
                ],
                None,
                vec![Supersession {
                    target,
                    kind: SupersessionKind::Reclassifies,
                    reason_code: 1,
                }],
                b"reclass",
                20,
            )
        };
        let rev_prop = |target: EntryRef| {
            mk_entry(
                EntryClass::REVISION,
                vec![
                    LegPayload::simple(Side::Debit, misc, Amount::new(usd, 100)),
                    LegPayload::simple(Side::Credit, cash, Amount::new(usd, 100)),
                ],
                None,
                vec![Supersession {
                    target,
                    kind: SupersessionKind::Revises,
                    reason_code: 1,
                }],
                b"rev",
                21,
            )
        };

        let non_entry = EntryRef {
            vid: cash,
            entry_digest: [0xaa; 32],
        };
        let txn_cx = ctx.txn();
        let txn = db.begin(&txn_cx).unwrap();

        // Non-Entry VId (account vertex) must return a lawful Refusal, never KernelError::Corrupt.
        let r_reclass =
            reclassification_admissible(&txn, &db, &book, usd, non_entry, &reclass_prop(non_entry))
                .expect("non-Entry target must refuse, not error as Corrupt")
                .expect_err("account VId is not a committed entry");
        assert_eq!(r_reclass.code, code::RECLASSIFICATION_SHAPE);
        assert_eq!(r_reclass.exit, exit::REFUSAL);

        let r_rev_non_entry =
            revision_admissible(&txn, &db, &book, non_entry, &rev_prop(non_entry))
                .expect("non-Entry target must refuse, not error as Corrupt")
                .expect_err("account VId is not a committed entry");
        assert_eq!(r_rev_non_entry.code, code::REVISION_SHAPE);
        assert_eq!(r_rev_non_entry.exit, exit::REFUSAL);

        // Pending hold must be refused by revision_admissible.
        let r_rev_pending =
            revision_admissible(&txn, &db, &book, pending_ref, &rev_prop(pending_ref))
                .expect("Pending target must refuse")
                .expect_err("Pending reservation cannot be revised");
        assert_eq!(r_rev_pending.code, code::REVISION_SHAPE);
        assert_eq!(r_rev_pending.exit, exit::REFUSAL);
        assert!(r_rev_pending.message.contains("Pending"));

        // Unfinalized Migration chunk must be refused by revision_admissible.
        let r_rev_mig = revision_admissible(&txn, &db, &book, mig_ref, &rev_prop(mig_ref))
            .expect("unfinalized Migration target must refuse")
            .expect_err("unfinalized migration chunk cannot be revised");
        assert_eq!(r_rev_mig.code, code::REVISION_SHAPE);
        assert_eq!(r_rev_mig.exit, exit::REFUSAL);
        assert!(r_rev_mig.message.contains("migration"));

        // Positive control: standing Original entry is admitted by both.
        reclassification_admissible(&txn, &db, &book, usd, orig, &reclass_prop(orig))
            .unwrap()
            .expect("standing Original entry must be reclassifiable");
        revision_admissible(&txn, &db, &book, orig, &rev_prop(orig))
            .unwrap()
            .expect("standing Original entry must be revisable");
        txn.abort();
    }
}
