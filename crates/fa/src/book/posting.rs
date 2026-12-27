//! Posting, planning, replanning, batches, migration, scratch rehearsal, documents/FX valuation, lots/assets, FX settlement, and functional trial balance facade methods on [`Book`].

use fa_journal::{KernelError, PostRequest, Posted};
use fa_model::Erasable;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{
    Book, BookError, BookKeys, Entropy, Outcome, PLAN_BINDINGS, Replanned, ScenarioScratch, Store,
};
use crate::async_book::ScratchReplayMode;

/// Which [`PLAN_BINDINGS`] differ between two PostEntry plans.
fn post_plan_changes(was: &fa_intents::PostPlan, now: &fa_intents::PostPlan) -> [bool; 6] {
    let (a, b) = (was.certificate(), now.certificate());
    [
        a.snapshot_seq != b.snapshot_seq,
        a.security_policy_epoch != b.security_policy_epoch,
        a.period != b.period,
        (a.principal, a.capability_commitment, a.expires_at)
            != (b.principal, b.capability_commitment, b.expires_at),
        was.prepared_entry() != now.prepared_entry(),
        a.effects_digest != b.effects_digest,
    ]
}

/// What became of a document since one of the caller's entries took its place
/// ([`Book::document_standing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentStanding {
    /// What that entry did still holds.
    Stands,
    /// The document was taken back since, by this reversal, and nothing has
    /// taken its place. Named when the caller may read it.
    Reversed(Option<VId>),
    /// Another entry stands for the document now, named when the caller may
    /// read it.
    Live(Option<VId>),
}

fn names_a_party(entry: &fa_model::EntryPayload) -> bool {
    entry.legs.iter().any(|leg| {
        leg.dimension_set
            .iter()
            .any(|(dimension, _)| *dimension == fa_model::PARTY_DIMENSION)
    })
}

/// Whether two similar entries are told apart by what they say of their
/// documents. Two numbers do that, and the claim law judges them. Two entries
/// that say nothing of a document leave the question to the warning. One
/// number against none, or a document declared to have none, does not.
fn numbers_tell_apart(
    planned: &fa_model::EntryPayload,
    similar: &fa_model::EntryPayload,
) -> Result<bool, KernelError> {
    use fa_model::DocumentIdentity::{Numbered, Unnumbered};
    let identity = |entry: &fa_model::EntryPayload| {
        entry
            .document_claim()
            .map(|claim| claim.map(|claim| claim.identity))
    };
    let (planned, similar) = (identity(planned)?, identity(similar)?);
    let declared_none =
        |identity: &Option<fa_model::DocumentIdentity>| matches!(identity, Some(Unnumbered { .. }));
    let numbered =
        |identity: &Option<fa_model::DocumentIdentity>| matches!(identity, Some(Numbered { .. }));
    Ok(!declared_none(&planned)
        && !declared_none(&similar)
        && numbered(&planned) == numbered(&similar))
}

fn named_changes(differs: [bool; 6]) -> Vec<&'static str> {
    PLAN_BINDINGS
        .into_iter()
        .zip(differs)
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
}

impl Book {
    /// Post one entry under the accounting laws (plan §5).
    pub fn post(&mut self, req: PostRequest) -> Outcome<Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post(&purposes, req)))
    }

    /// What this exact request already recorded, without posting anything:
    /// `None` while its key is free. See [`crate::AsyncBook::recorded_post`].
    pub fn recorded_post(&mut self, req: PostRequest) -> Outcome<Option<Posted>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.recorded_post(&purposes, req)))
    }

    /// Commit one entry or retain a catalog-admitted refusal under its key.
    /// Corrected content requires a fresh key after a durable refusal.
    pub fn post_recording_refusal(&mut self, req: PostRequest) -> Outcome<fa_journal::PostOutcome> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_recording_refusal(&purposes, req)))
    }

    /// Post a correction: the exact Reversal of a target and its corrected
    /// Replacement, both or neither, at one commit sequence (plan §8.2,
    /// FA-INV-08.replacement-paired).
    pub fn post_replacement_pair(
        &mut self,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Outcome<(Posted, Posted)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.post_replacement_pair(&purposes, reversal, replacement)
        ))
    }

    /// Rehearse an exact reversal and replacement together without writing.
    /// Their sealed requests and native effects travel in one portable plan.
    pub fn plan_replacement(
        &mut self,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_replacement_with_history(&purposes, reversal, replacement, capability)
        ))
    }

    /// Commit both members of a reviewed correction and their retaining
    /// certificate atomically; exact retries return the original pair.
    pub fn commit_replacement_plan(
        &mut self,
        plan: fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<(Posted, Posted)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.commit_replacement_plan(&purposes, plan, capability)))
    }

    /// Resolve a balancing request's available amount for a sealed approval
    /// review. This publishes nothing and grants no posting permission. Restore
    /// its request form, run `plan`, and require the reviewed proposal digest
    /// before committing; a changed amount requires a new review and approvals.
    pub fn review_balancing(
        &mut self,
        proposal: fa_model::EntryPayload,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.review_balancing(&purposes, proposal, capability))
    }

    /// Rehearse an intent through the posting kernel without publishing.
    ///
    /// The portable plan retains the original sealed proposal and approvals,
    /// and binds the actual staged effects to this book's current sequence
    /// and the supplied capability. This first slice requires any necessary
    /// approvals to exist already; an intervening publication requires a new
    /// plan. Planning neither records an entry nor consumes its idempotency key.
    pub fn plan(
        &mut self,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_with_history(&purposes, intent, capability)
        ))
    }

    /// The dry-run warnings about `plan` (plan §5.1; see
    /// [`crate::plan_warnings`]), read at its snapshot. `capability` is the
    /// one that planned it; the duplicate and unusual-account checks need it
    /// to read the book.
    pub fn plan_warnings(
        &self,
        plan: &fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Result<crate::PlanWarnings, BookError> {
        with_store!(&self.store, core => core.plan_warnings(&self.purposes(), plan, capability))
    }

    /// Check whether `proposal` matches a live entry (or staged draft peer)
    /// under `duplicates.same_same_different`, gated on current whole-book
    /// read authority (Doctrine 8; bead fa-d5un).
    pub fn possible_duplicate_warning(
        &self,
        proposal: &fa_model::EntryPayload,
        capability: &fa_journal::Capability,
        at: Option<CommitSeq>,
        extra_peers: &[(VId, &fa_model::EntryPayload)],
    ) -> Result<Option<crate::PlanWarning>, BookError> {
        with_store!(&self.store, core => core.possible_duplicate_warning(
            &self.purposes(),
            proposal,
            capability,
            at,
            extra_peers,
        ))
    }

    /// [`Book::possible_duplicate_warning`] for an entry about to be posted,
    /// and whether the post needs a reason (plan §10.4; bead fa-r8zg.38): it
    /// does when both entries name a party and a document number cannot tell
    /// them apart, because one has none. `None` for a repeated command, which
    /// only finds its own entry.
    pub fn similar_entries(
        &self,
        proposal: &fa_model::EntryPayload,
        capability: &fa_journal::Capability,
        peers: &[(VId, &fa_model::EntryPayload)],
    ) -> Result<Option<(crate::PlanWarning, bool)>, BookError> {
        // Some only for a caller who may read the whole book now.
        let Some(warning) = self.possible_duplicate_warning(proposal, capability, None, peers)?
        else {
            return Ok(None);
        };
        let own = fa_model::entry_vid(
            proposal.book_id,
            &proposal.principal_ref.0.to_le_bytes(),
            &proposal.idempotency_key,
        );
        with_store!(&self.store, core => core.query(&self.purposes(), |db, _| {
            let head = db.frontier().map_err(KernelError::from)?;
            if fa_journal::post::read_entry_at(db, own, head)?.is_some() {
                return Ok(None);
            }
            let mut needs_reason = false;
            for &vid in &warning.entries {
                let recorded = fa_journal::post::read_entry_at(db, vid, head)?;
                let similar = recorded
                    .as_ref()
                    .map(|(entry, _)| &entry.proposal)
                    .or_else(|| peers.iter().find(|(peer, _)| *peer == vid).map(|(_, p)| *p));
                if let Some(similar) = similar
                    && names_a_party(proposal)
                    && !numbers_tell_apart(proposal, similar)?
                {
                    needs_reason = true;
                }
            }
            Ok(Some((warning, needs_reason)))
        }))
    }

    /// Commit the exact rehearsed intent under the caller's current authority.
    ///
    /// The kernel authenticates the plan, repeats its accounting and authority
    /// checks, and compares the staged effects before publishing. It retains
    /// the plan as an immutable graph certificate linked to the entry in the
    /// same transaction. Its public digest is a locator, not a native object
    /// ID; the entry's native `plan_certificate` envelope field remains absent.
    /// An exact retry returns the original recorded entry without writing.
    pub fn commit_plan(
        &mut self,
        plan: fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.commit_plan(
            &purposes, plan, capability,
        )))
    }

    /// What a stale plan's PlanInvalidated carries (plan §10.4: refused
    /// "with `PlanInvalidated {changed: [...]}` and a fresh plan, never
    /// silently re-planned"): the stale plan's own intent rehearsed again
    /// under `capability` at the current head, and the certificate fields
    /// that differ. Nothing is committed; committing the fresh plan is the
    /// caller's explicit act. A refused rehearsal (the period closed, the
    /// key recorded meanwhile) is returned as the refusal it is.
    pub fn replan(
        &mut self,
        stale: &fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned> {
        let plan = match self.plan(stale.intent().clone(), capability)? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let changed = named_changes(post_plan_changes(stale, &plan));
        Ok(Ok(Replanned { plan, changed }))
    }

    /// [`Book::replan`] for a correction (Reversal and Replacement): both
    /// members' intents rehearsed again together; a binding is named when it
    /// differs in either member.
    pub fn replan_replacement(
        &mut self,
        stale: &fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned<fa_intents::ReplacementPlan>> {
        let plan = match self.plan_replacement(
            stale.reversal().intent().clone(),
            stale.replacement().intent().clone(),
            capability,
        )? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reversal = post_plan_changes(stale.reversal(), plan.reversal());
        let replacement = post_plan_changes(stale.replacement(), plan.replacement());
        let changed = named_changes(std::array::from_fn(|i| reversal[i] || replacement[i]));
        Ok(Ok(Replanned { plan, changed }))
    }

    /// [`Book::replan`] for an atomic batch: the same ordered batch
    /// rehearsed again. A batch certificate binds no single period, so
    /// `period` is never named; `entry` is its prepared members' digest.
    pub fn replan_batch(
        &mut self,
        stale: &fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Replanned<fa_intents::BatchPlan>> {
        let plan = match self.plan_batch(stale.batch().clone(), capability)? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (a, b) = (stale.certificate(), plan.certificate());
        let changed = named_changes([
            a.snapshot_seq != b.snapshot_seq,
            a.security_policy_epoch != b.security_policy_epoch,
            false,
            (a.principal, a.capability_commitment, a.expires_at)
                != (b.principal, b.capability_commitment, b.expires_at),
            a.prepared_digest != b.prepared_digest,
            a.effects_digest != b.effects_digest,
        ]);
        Ok(Ok(Replanned { plan, changed }))
    }

    /// Bind a generated service release to the prefix and capability that
    /// established the funding was live and wholly unapplied. This tag can
    /// restrict a rehearsal, never authorize a posting.
    pub fn service_recognition_basis_tag(
        &self,
        at: CommitSeq,
        capability: &fa_journal::Capability,
    ) -> Result<fa_model::Tag, BookError> {
        let commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("recognition capability: {e}")))?;
        let basis = fa_journal::batch::service_recognition_basis(at, &commitment);
        Ok(fa_model::Tag {
            key: fa_journal::batch::SERVICE_RECOGNITION_TAG.into(),
            value: self.seal_tag_bytes(basis.to_vec())?,
        })
    }

    /// Rehearse an atomic batch without publishing any member or consuming keys.
    /// Every member runs the posting laws against the earlier members' staged
    /// effects, so an invoice and its application can be reviewed together.
    /// The portable plan binds the complete ordered request, resolved entries,
    /// caller capability and snapshot. Any required approvals must exist first.
    pub fn plan_batch(
        &mut self,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_batch_with_history(&purposes, batch, capability)
        ))
    }

    /// Commit an exact reviewed batch and retain its certificate atomically.
    /// Current authority and every member's accounting laws are rechecked;
    /// a stale basis or different native effect refuses the complete batch.
    /// An exact retry verifies and returns the original recorded outcome.
    pub fn commit_batch_plan(
        &mut self,
        plan: fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.commit_batch_plan(&purposes, plan, capability)
        ))
    }

    /// Commit an atomic batch of entries (plan §5.8): all or none, in order,
    /// each member seeing the earlier members' effects, with the batch's
    /// key-derived IntentOutcome. An identical retry returns the recorded
    /// outcome without writing; the same key with different members is an
    /// idempotency conflict.
    pub fn post_batch(
        &mut self,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_batch(
            &purposes, batch, capability,
        )))
    }

    /// Post with a balancing leg (plan §5.5): leg `leg` moves at most what its
    /// account's limit admits, decided inside the posting transaction; the
    /// request is the entry's identity (`fa post --balancing`).
    pub fn post_balancing(&mut self, req: PostRequest, leg: u16) -> Outcome<fa_journal::Balanced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_balancing(&purposes, req, leg)))
    }

    /// Build the `Open` control proposal for `body` (plan §8.6).
    #[allow(clippy::too_many_arguments)]
    pub fn open_migration_proposal(
        &self,
        principal: VId,
        body: &fa_journal::RunBody,
        citations: Vec<fa_model::EvidenceRef>,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.open_migration_proposal(
            principal, body, citations, idempotency_key, description,
        ))
    }

    /// Open a migration run (plan §8.6): journal its body — the legacy trial
    /// balance as typed lines — and its `Open` record citing the trial
    /// balance document. Chunks then post as `Migration` entries naming the
    /// run and stay invisible until the run is finalized.
    pub fn open_migration_run(
        &mut self,
        body: &fa_journal::RunBody,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_migration_run(&purposes, body, req)))
    }

    /// Build a native source-binding control for the exact retained package.
    pub fn migration_source_proposal(
        &self,
        principal: VId,
        run: &fa_journal::Run,
        manifest: &fa_model::migration_source::SourceManifest,
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.migration_source_proposal(
            principal, run, manifest, description,
        ))
    }

    /// Bind an empty migration run to all proposals in its retained package.
    /// A later finalization cannot omit a cancelling pair or replace a member.
    pub fn bind_migration_source(
        &mut self,
        manifest: &fa_model::migration_source::SourceManifest,
        package_bytes: &[u8],
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bind_migration_source(
            &purposes, manifest, package_bytes, req,
        )))
    }

    /// Return the authenticated source population, or `None` for a legacy
    /// unbound run. Absence never establishes source completeness.
    pub fn migration_source_manifest(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_model::migration_source::SourceManifest>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.migration_source_manifest(
                &scope.purposes, run, Some(seq),
            ))?,
        ))
    }

    /// Plan a run's `Finalize` (or `Abandon`) against the head: the proposal
    /// whose digest the approvers approve. Its `tie_out_digest` binds the
    /// chunks committed so far (Doctrine 8).
    #[allow(clippy::too_many_arguments)]
    pub fn plan_migration_transition(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
        control_kind: u8,
        principal: VId,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Outcome<fa_model::EntryPayload> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Migrate,
            "planning a migration transition",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.plan_migration_transition(
            &scope.purposes, run, control_kind, principal, idempotency_key, description,
        ))
    }

    /// Rehearse one migration chunk before anyone approves it
    /// ([`fa_journal::rehearse_chunk`]): a chunk whose run or period would
    /// refuse it is refused here, not after its approvers signed it. A
    /// missing approval is no refusal, and nothing is published.
    pub fn rehearse_migration_chunk(
        &mut self,
        proposal: fa_model::EntryPayload,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rehearse_migration_chunk(&purposes, proposal, capability)
        ))
    }

    /// Finalize or abandon a migration run (one control record).
    pub fn transition_migration_run(
        &mut self,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_migration_run(&purposes, req)))
    }

    /// The migration run at `run`, as of `known_at` (head when `None`, Doctrine 8).
    pub fn migration_run(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_journal::Run>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.migration_run(&scope.purposes, run, Some(seq)))?,
        ))
    }

    /// Fold `run`'s chunks as known at `known_at` (head when `None`) against
    /// its declared trial balance lines (plan §8.6, Doctrine 8).
    pub fn migration_tie_out(
        &self,
        capability: &fa_policy::Capability,
        run: &fa_journal::Run,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::TieOut> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.migration_tie_out(&scope.purposes, run, Some(seq)))?,
        ))
    }

    /// With current whole-book Read authority, replay the accounting history
    /// through `prefix` (head when `None`) into a fresh in-memory scratch
    /// book (plan §15.2). It copies the same objects, byte for byte.
    /// Normally only accounting commits consume
    /// scratch sequences. Prefixes containing native reconciliation claims
    /// preserve their source coordinates with real no-op publications for
    /// omitted maintenance, after verifying the source history. Returns
    /// the scratch book (its database opened with `keys`, sealing with
    /// `entropy`, its checkpoints signed with `keys`' checkpoint key) and
    /// the [`fa_journal::SeqMap`] binding the two histories. External
    /// documents remain in the source's immutable blob store; that store
    /// must remain available for subsequent scratch reads.
    pub fn replay_into_scratch(
        &mut self,
        capability: &fa_policy::Capability,
        prefix: Option<CommitSeq>,
        keys: BookKeys,
        entropy: Entropy,
    ) -> Outcome<(Book, fa_journal::SeqMap)> {
        let admission = with_store!(&self.store, core => {
            core.admit_whole_book_read(&self.purposes(), capability)
        })?;
        if let Err(refusal) = admission {
            return Ok(Err(refusal));
        }
        self.replay_into_scratch_with_mode(
            prefix,
            keys,
            entropy,
            ScratchReplayMode::ProtectedCoordinates,
        )
    }

    fn replay_into_scratch_with_mode(
        &mut self,
        prefix: Option<CommitSeq>,
        keys: BookKeys,
        entropy: Entropy,
        mode: ScratchReplayMode,
    ) -> Outcome<(Book, fa_journal::SeqMap)> {
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let db = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let replayed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::Memory(copy), map)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::ScratchDir(copy), map)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.replay_into_with_mode(
                    &scratch_purposes,
                    db,
                    &keys,
                    prefix,
                    entropy,
                    mode,
                ))?
                .map(|(copy, map)| (Store::ScratchDir(copy), map)),
        };
        let (store, map) = match replayed {
            Ok(replayed) => replayed,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            map,
        )))
    }

    /// Rehearse the exact draft retained at `known_at` in a separate memory
    /// book. Current whole-book Read authority is required before source
    /// observation. Each intent retains its original planner capability and
    /// approvals; all members publish together only in the returned scratch
    /// book. Neither book's draft is promoted by this review.
    ///
    /// The selected source coordinates are preserved through real scratch
    /// publications, including no-op maintenance placeholders, so sequence
    /// dependent expiry and retained accounting evidence keep their meaning.
    pub fn rehearse_draft_at(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        name: &str,
        known_at: CommitSeq,
    ) -> Outcome<(Book, fa_journal::DraftRehearsal)> {
        if let Err(refusal) = self.read_scope(principal, capability)? {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::reach(
            capability,
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: fa_policy::Observes::At(known_at),
                periods: None,
                through: None,
                accounts: None,
            },
            None,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let request = fa_journal::DraftRehearsalRequest {
            name: name.to_string(),
            known_at,
        };
        let entropy = Entropy::production();
        let rehearsed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::Memory(copy), rehearsal)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.rehearse_draft_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
        };
        let (store, rehearsal) = match rehearsed {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            rehearsal,
        )))
    }

    /// Rehearse a close graph's monetary effects in one owned scratch book.
    /// Original-source current authority is admitted before allocation or
    /// observation and never replaced by the historical scratch policy.
    pub(crate) fn rehearse_close_effects_at(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        names: Vec<String>,
        known_at: CommitSeq,
        recurring: Option<fa_journal::draft::ReviewedRecurringTask<'_>>,
    ) -> Outcome<(Book, fa_journal::draft::CloseEffectsRehearsal)> {
        if let Err(refusal) = self.read_scope(principal, capability)? {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::reach(
            capability,
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: fa_policy::Observes::At(known_at),
                periods: None,
                through: None,
                accounts: None,
            },
            None,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let request = fa_journal::draft::DraftSequenceRehearsalRequest { names, known_at };
        let entropy = Entropy::production();
        let rehearsed = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::Memory(copy), rehearsal)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.rehearse_close_effects_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    capability,
                    request,
                    entropy,
                    recurring,
                ))?
                .map(|(copy, rehearsal)| (Store::ScratchDir(copy), rehearsal)),
        };
        let (store, rehearsal) = match rehearsed {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            rehearsal,
        )))
    }

    /// A scenario's materialization in a fresh memory book with its own keys
    /// and runtime, as a draft rehearsal is: the native factory replays this
    /// book at `fork_at` and posts `requests` in order (plan §15.2).
    pub(crate) fn materialize_scenario_scratch(
        &mut self,
        fork_at: CommitSeq,
        coordinates: fa_journal::scenario::Coordinates,
        requests: Vec<fa_journal::PostRequest>,
    ) -> Result<Result<ScenarioScratch, fa_journal::scenario::MaterializeRefusal>, BookError> {
        let keys = BookKeys::generate(&Entropy::production())?;
        let owner_token = keys.owner_token();
        let (scratch_runtime, scratch_root) = Self::runtime_and_root()?;
        let scratch_purposes = PurposeContexts::narrow_runtime_root(&scratch_root);
        let target = scratch_runtime.block_on(async {
            Database::open_memory(&scratch_purposes.commit(), keys.inner.clone()).await
        })?;
        let entropy = Entropy::production();
        let materialized = match &mut self.store {
            Store::Memory(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::Memory(copy), map, entries)),
            Store::Dir(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::ScratchDir(copy), map, entries)),
            Store::ScratchDir(core) => scratch_runtime
                .block_on(core.materialize_scenario_into(
                    &scratch_purposes,
                    target,
                    &keys,
                    fork_at,
                    coordinates,
                    requests,
                    entropy,
                ))?
                .map(|(copy, map, entries)| (Store::ScratchDir(copy), map, entries)),
        };
        let (store, map, entries) = match materialized {
            Ok(materialized) => materialized,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            Book {
                runtime: scratch_runtime,
                root: scratch_root,
                store,
                owner_token,
            },
            map,
            entries,
        )))
    }

    /// With current whole-book Read authority on the source, verify
    /// `scratch` against the [`fa_journal::SeqMap`] of its replay from this book.
    pub fn verify_replay(
        &self,
        capability: &fa_policy::Capability,
        scratch: &Book,
        map: &fa_journal::SeqMap,
    ) -> Outcome<fa_registers::replay::ReplayVerification> {
        with_store!(&self.store, source => with_store!(&scratch.store, copy => {
            source.verify_replay(&self.purposes(), capability, copy, map)
        }))
    }

    /// Record a document (plan §9.1): content-addressed; the same bytes of
    /// the same kind are the recorded outcome. A document past the inline
    /// bound (`fa_journal::evidence::inline_document_bound`: what one
    /// substrate row holds, at most `evidence_policy.toml
    /// max_document_bytes`) keeps its bytes in the book's blob store, its
    /// commitment inline.
    pub fn add_document(
        &mut self,
        doc: &fa_journal::Document,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.add_document(&purposes, doc)))
    }

    /// Supply evidence under the calling session's capability. The kernel
    /// derives the uploader and provenance grade and checks current authority
    /// before observing an existing document or publishing its custody receipt.
    /// Inline and large documents use this book's configured storage, never
    /// the trusted owner intake path. A retry preserves the original provenance.
    /// Hosts bind the capability; this method does not authenticate a transport
    /// or grant an Agent monetary posting authority on trunk.
    pub fn upload_document(
        &mut self,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.upload_document(
            &purposes, capability, request,
        )))
    }

    /// Supply evidence with a cryptographically verified provenance proof
    /// (`ThirdPartySigned` against the book's active `TrustAnchorSet`, or
    /// `Connector` with a registered connector's transcript digest; plan §9.3,
    /// bead `fa-81lu`).
    pub fn upload_verified_document(
        &mut self,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
        proof: &fa_journal::DocumentProvenanceProof,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.upload_verified_document(
            &purposes, capability, request, proof,
        )))
    }

    /// Upload canonical Rate evidence under the authenticated holder's
    /// existing upload policy. Source and retrieval metadata are assertions
    /// by that uploader; the rate receives no implied provider provenance.
    pub fn upload_fx_rate(
        &mut self,
        capability: &fa_journal::Capability,
        rate: &crate::FxRateDocument,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.upload_fx_rate(
            &purposes, capability, rate,
        )))
    }

    /// Value a proposal from retained Rate evidence without publishing.
    /// The ordinary post/plan path independently verifies these base amounts.
    pub fn value_fx_proposal(
        &mut self,
        capability: &fa_journal::Capability,
        proposal: fa_model::EntryPayload,
        law: crate::FxLawId,
        rate_oids: &[fa_model::Oid],
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.value_fx_proposal(
            &purposes, capability, proposal, law, rate_oids, &mut budget,
        )))
    }

    /// Repeat the valuation of a retained proposal from Rate documents the
    /// caller has read in full. This needs `Read` alone, because it prepares no
    /// posting: a new proposal is valued by [`Self::value_fx_proposal`], which
    /// also checks the custody of its rates, and the posting kernel computes
    /// the values of either again.
    pub fn repeat_fx_valuation(
        &self,
        capability: &fa_journal::Capability,
        proposal: fa_model::EntryPayload,
        law: crate::FxLawId,
        rates: &[crate::FxRateDocument],
    ) -> Outcome<fa_model::EntryPayload> {
        let spec = match self.spec(capability)? {
            Ok(spec) => spec,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        Ok(fa_journal::fx::value_proposal(
            &mut budget,
            proposal,
            &spec,
            &self.context().units,
            law,
            rates,
        ))
    }

    /// Derive an FX proposal for the holder's own open draft without granting
    /// document or balance reads. Every generated effect is admitted before
    /// return and independently validated when the intent enters the draft.
    pub fn value_fx_proposal_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        proposal: fa_model::EntryPayload,
        law: crate::FxLawId,
        rate_oids: &[fa_model::Oid],
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.value_fx_proposal_in_draft(
            &purposes, capability, name, proposal, law, rate_oids, &mut budget,
        )))
    }

    /// The legal entity a numbered document belongs to (bead fa-r8zg.38):
    /// see [`fa_journal::entity::document_entity`]. Current posting authority
    /// is checked before the immutable book spec is read, and only the
    /// caller's own legs are resolved.
    pub fn document_entity(
        &self,
        capability: &fa_journal::Capability,
        legs: &[fa_model::LegPayload],
        named: Option<&str>,
    ) -> Outcome<Option<String>> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Post,
            "resolving a document's legal entity",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let spec = with_store!(&self.store, core => core.spec(&self.purposes()))?;
        Ok(fa_journal::entity::document_entity(&spec, legs, named))
    }

    /// The entry that opened the place which `named` holds or held under its
    /// document (bead fa-r8zg.38): a request beside that place names this
    /// entry, so it stays the same request when the place is corrected.
    /// `None` when `named` took no place, or when it or the first entry is
    /// none that this capability may post against.
    pub fn document_place_start(
        &mut self,
        capability: &fa_journal::Capability,
        named: VId,
    ) -> Outcome<Option<VId>> {
        match self.read_posting_target(capability, named)? {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(Ok(None)),
            Err(refusal) => return Ok(Err(refusal)),
        }
        let first = with_store!(&self.store, core => {
            core.document_place_start(&self.purposes(), named)
        })?;
        Ok(Ok(match first {
            Some(first) if first != named => self
                .read_posting_target(capability, first)?
                .ok()
                .flatten()
                .map(|_| first),
            first => first,
        }))
    }

    /// What became of the document that `posted`, an entry of the caller's
    /// own, entered or took back (bead fa-r8zg.38): a repeated command finds
    /// its old entry, which may have been reversed or replaced since. `None`
    /// when the entry names no document or is not the caller's. A caller who
    /// may not read the whole book is told that another entry stands for the
    /// document, or took it back, but not which.
    pub fn document_standing(
        &self,
        capability: &fa_journal::Capability,
        posted: VId,
    ) -> Outcome<Option<DocumentStanding>> {
        use fa_journal::outcome::document_claim::DocumentStanding as Standing;
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Post,
            "reading what became of your own entry",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let standing = with_store!(&self.store, core => core.document_standing(
            &self.purposes(), capability.holder(), posted,
        ))?;
        let may_name = capability.holds(fa_policy::Op::Read) && !capability.is_scoped();
        Ok(Ok(standing.map(|standing| match standing {
            Standing::Live(entry) | Standing::Emptied(entry) if entry.vid == posted => {
                DocumentStanding::Stands
            }
            Standing::Live(entry) => DocumentStanding::Live(may_name.then_some(entry.vid)),
            Standing::Emptied(reversal) => {
                DocumentStanding::Reversed(may_name.then_some(reversal.vid))
            }
        })))
    }

    /// Derive a named proportional hold resolution without publication.
    /// Current authority is checked before reading the immutable book spec;
    /// journal admission later authenticates the hold and recomputes every
    /// native amount, including holds staged earlier in the same batch.
    pub fn prepare_proportional_post(
        &self,
        capability: &fa_journal::Capability,
        hold: &fa_model::EntryPayload,
        law_name: &str,
        rate_text: &str,
    ) -> Outcome<fa_journal::PreparedProportionalPost> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Post,
            "preparing a proportional hold resolution",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let Some(law) = fa_money::proportional_post::ProportionalPostLaw::from_name(law_name)
        else {
            return Ok(Err(fa_journal::proportional::refusal(
                "unknown proportional-post law; name BalancedLargestRemainder",
            )));
        };
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::ArithmeticBudget::new(
            &arithmetic,
            fa_money::BudgetLimits::uniform(10_000_000, 0),
            fa_money::proportional_post::MAX_PROPORTIONAL_POST_RATE_BYTES,
        );
        let rate = if let Some((numerator, denominator)) = rate_text.split_once('/') {
            fa_money::Rate::from_ratio(&mut budget, numerator.trim(), denominator.trim())
        } else {
            fa_money::Rate::from_decimal(&mut budget, rate_text)
        };
        let rate = match rate {
            Ok(rate) => rate,
            Err(error) => return Ok(Err(fa_journal::proportional::refusal(error))),
        };
        let spec = with_store!(&self.store, core => core.spec(&self.purposes()))?;
        Ok(fa_journal::prepare_proportional_post(
            &mut budget,
            &spec,
            &self.context().units,
            hold,
            law,
            &rate,
        ))
    }

    /// Decode the named proportional basis of a caller-owned proposal for
    /// review. This is bounded pure arithmetic, performs no storage reads,
    /// and does not authenticate the proposal or grant posting authority.
    pub fn proportional_post_basis(
        &self,
        proposal: &fa_model::EntryPayload,
    ) -> Result<
        Option<(
            fa_money::proportional_post::ProportionalPostLaw,
            fa_money::Rate,
        )>,
        fa_journal::Refusal,
    > {
        let Some((_, bytes)) = proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::PROPORTIONAL_POST_EXTENSION)
        else {
            return Ok(None);
        };
        let basis = fa_model::ProportionalPostBasis::decode(bytes)
            .map_err(fa_journal::proportional::refusal)?;
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::ArithmeticBudget::new(
            &arithmetic,
            fa_money::BudgetLimits::uniform(10_000_000, 0),
            fa_money::proportional_post::MAX_PROPORTIONAL_POST_RATE_BYTES,
        );
        let rate = fa_money::Rate::decode(&mut budget, &basis.rate_bytes)
            .map_err(fa_journal::proportional::refusal)?;
        Ok(Some((basis.law, rate)))
    }

    /// Derive exact lot quantity and cost relief under the account's journaled
    /// policy. The proposal uses the ordinary plan/commit protocol and keeps its
    /// observed basis; later source changes require a new preparation.
    pub fn prepare_lot_disposal(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal(&purposes, capability, request, template)
        ))
    }

    /// Derive a reviewed disposal for the explicitly confined draft owner.
    /// The source population remains internal to the disposal law; callers
    /// receive only the existing reviewed quantity, cost and applications.
    pub fn prepare_lot_disposal_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal_in_draft(&purposes, capability, name, request, template)
        ))
    }

    /// Prepare an owned-draft disposal from acquisition VID/ordinal selectors.
    /// Target digests are resolved internally under current Post admission;
    /// the caller receives only the ordinary derived, reviewed proposal.
    pub fn prepare_lot_disposal_targets_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_lot_disposal_targets_in_draft(
                &purposes, capability, name, request, targets, template
            )
        ))
    }

    /// Derive atomic COGS / inventory quantity and capitalized-cost relief onto
    /// a sales-invoice template carrying revenue / receivable legs (`fa-txgy.5`).
    pub fn prepare_invoice_with_lot_relief(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief(&purposes, capability, request, template)
        ))
    }

    /// Derive atomic sales-invoice COGS relief for the holder's own open draft.
    pub fn prepare_invoice_with_lot_relief_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief_in_draft(
                &purposes, capability, name, request, template
            )
        ))
    }

    /// Derive SpecificId sales-invoice COGS relief from explicit `(vid, ordinal)`
    /// targets inside the holder's own open draft.
    pub fn prepare_invoice_with_lot_relief_targets_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_invoice_with_lot_relief_targets_in_draft(
                &purposes, capability, name, request, targets, template
            )
        ))
    }

    /// Register immutable source-bound straight-line asset cost terms.
    pub fn create_asset_schedule(
        &mut self,
        request: crate::AssetScheduleRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetScheduleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.create_asset_schedule(&purposes, request, capability)
        ))
    }

    /// Commit the exact retained schedule review with current approvals.
    pub fn create_asset_schedule_proposal(
        &mut self,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetScheduleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.create_asset_schedule_proposal(&purposes, proposal, approvals, capability)
        ))
    }

    pub fn asset_schedules(
        &mut self,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::StoredAssetSchedule>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.asset_schedules(&purposes, known_at, capability)
        ))
    }

    /// Read the native asset register at one recorded prefix. This includes
    /// every effect recorded there and is not an effective-as-of statement.
    pub fn asset_register(
        &mut self,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AssetRegister> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.asset_register(&purposes, known_at, capability)
        ))
    }

    /// Discover the native asset charges for a period at a fixed prefix.
    pub fn period_asset_charges(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PeriodAssetCharges> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.period_asset_charges(&purposes, period, known_at, capability)
        ))
    }

    /// Compute a finite cumulative charge from immutable acquisition history.
    pub fn prepare_asset_charge(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::AssetChargeRequest,
        template: &fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedAssetCharge> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_asset_charge(&purposes, capability, request, template)
        ))
    }

    /// Compute a source-bound fixed-asset disposal (full, partial, scrap, or
    /// trade-in; `fa-r8zg.40`).
    pub fn prepare_asset_disposal(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::asset_cost::AssetDisposalRequest,
        template: &fa_model::EntryPayload,
    ) -> Outcome<crate::asset_cost::PreparedAssetDisposal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_asset_disposal(&purposes, capability, request, template)
        ))
    }

    /// Compute a source-bound fixed-asset impairment or IFRS impairment
    /// reversal (`fa-r8zg.40`).
    pub fn prepare_asset_impairment(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::asset_cost::AssetImpairmentRequest,
        template: &fa_model::EntryPayload,
    ) -> Outcome<crate::asset_cost::PreparedAssetImpairment> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_asset_impairment(&purposes, capability, request, template)
        ))
    }

    /// Reconcile the fixed-asset register against actual general-ledger
    /// balances, listing unscheduled assets (such as Land) as `"not scheduled"`
    /// (`fa-r8zg.40`).
    pub fn reconcile_asset_register(
        &mut self,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::asset_cost::AssetRegisterReconciliation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.reconcile_asset_register(&purposes, known_at, capability)
        ))
    }

    /// Install or change an account's journaled lot law. Changes require the
    /// policy's independent approvals over the exact reviewed proposal.
    pub fn set_lot_policy(
        &mut self,
        request: crate::LotPolicyRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::LotPolicyRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_lot_policy(&purposes, request, capability)
        ))
    }

    /// Publish an unchanged lot-policy review under the caller's authority.
    pub fn set_lot_policy_proposal(
        &mut self,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::LotPolicyRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_lot_policy_proposal(&purposes, proposal, approvals, capability)
        ))
    }

    /// Prepare an account limit change for review: the proposal approvers
    /// sign and what the kernel saw. Nothing is written (`fa-r8zg.26`).
    pub fn review_account_limit_change(
        &mut self,
        request: fa_journal::limit::AccountLimitChangeRequest<'_>,
    ) -> Outcome<(
        fa_model::EntryPayload,
        fa_journal::limit::LimitChangePreview,
    )> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.review_account_limit_change(&purposes, request)
        ))
    }

    /// Record an unchanged, approved limit-change review.
    pub fn change_account_limit(
        &mut self,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::limit::LimitChangeRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.change_account_limit(&purposes, proposal, approvals, capability)
        ))
    }

    /// The limit in force on an account at a recorded prefix, and the changes
    /// that led to it.
    pub fn account_limit_history(
        &mut self,
        account: fgdb_types::VId,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::AccountLimitHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.account_limit_history(&purposes, account, known_at, capability)
        ))
    }

    /// Select the lot policy at an explicit recorded coordinate under current
    /// read authority, retaining the immutable policy control's full identity.
    pub fn lot_policy_at(
        &mut self,
        account: fgdb_types::VId,
        known_at: Option<fgdb_types::CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<crate::StoredLotPolicy>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.lot_policy_at(&purposes, account, known_at, capability)
        ))
    }

    /// Complete a foreign-currency Reclassification from its source leg's
    /// retained carrying value (`fa-r8zg.27`), on trunk or for one's own draft.
    pub fn prepare_foreign_reclassification(
        &mut self,
        capability: &fa_journal::Capability,
        draft: Option<&str>,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_foreign_reclassification(&purposes, capability, draft, template)
        ))
    }

    /// Derive a single foreign open item's exact remaining carrying basis,
    /// producing an ordinary proposal for the existing plan/commit protocol.
    pub fn prepare_fx_settlement(
        &mut self,
        capability: &fa_journal::Capability,
        request: &crate::FxSettlementRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlement> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement(
            &purposes, capability, request, template, &mut budget,
        )))
    }

    /// Prepare distinct foreign items as one entry under one retained rate.
    pub fn prepare_fx_settlement_group(
        &mut self,
        capability: &fa_journal::Capability,
        requests: &[crate::FxSettlementRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlementGroup> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group(
            &purposes, capability, requests, template, &mut budget,
        )))
    }

    /// Derive only the admitted effects of one foreign settlement for the
    /// holder's own open draft, without disclosing the source's open balances.
    pub fn prepare_fx_settlement_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::FxSettlementRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_in_draft(
            &purposes, capability, name, request, template, &mut budget,
        )))
    }

    /// Derive one complete foreign-settlement group under the explicitly
    /// confined draft capability; ordinary Read authority is not widened.
    pub fn prepare_fx_settlement_group_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        requests: &[crate::FxSettlementRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_in_draft(
            &purposes, capability, name, requests, template, &mut budget,
        )))
    }

    /// Derive one foreign settlement with explicit base-currency differences,
    /// producing an ordinary proposal for the existing plan/commit protocol.
    pub fn prepare_fx_settlement_with_differences(
        &mut self,
        capability: &fa_journal::Capability,
        request: &crate::FxSettlementWithDifferencesRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlement> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_with_differences(
            &purposes, capability, request, template, &mut budget,
        )))
    }

    /// Prepare distinct foreign items and their explicit differences under one rate.
    pub fn prepare_fx_settlement_group_with_differences(
        &mut self,
        capability: &fa_journal::Capability,
        requests: &[crate::FxSettlementWithDifferencesRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedFxSettlementGroup> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_with_differences(
            &purposes, capability, requests, template, &mut budget,
        )))
    }

    /// Derive explicit settlement differences and carrying effects for the
    /// holder's own open draft, without disclosing the source's open balances.
    pub fn prepare_fx_settlement_with_differences_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::FxSettlementWithDifferencesRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_with_differences_in_draft(
            &purposes, capability, name, request, template, &mut budget,
        )))
    }

    /// Derive a complete settlement group with explicit differences under the
    /// confined draft capability; ordinary Read authority is not widened.
    pub fn prepare_fx_settlement_group_with_differences_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        requests: &[crate::FxSettlementWithDifferencesRequest],
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_fx_settlement_group_with_differences_in_draft(
            &purposes, capability, name, requests, template, &mut budget,
        )))
    }

    /// Derive the duty-bearing customs valuation basis in functional currency
    /// from a retained official Rate document (`fa-txgy.4`). Never posts or
    /// sets book carrying value.
    pub fn derive_customs_basis(
        &mut self,
        capability: &fa_journal::Capability,
        foreign_invoice: fa_money::Amount,
        customs_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::CustomsBasis> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_customs_basis(
            &purposes, capability, foreign_invoice, customs_rate_oid, &mut budget,
        )))
    }

    /// Plan an advance payment on a foreign-currency purchase from the payment
    /// date's retained `SpotClose` Rate document (`fa-txgy.4`).
    pub fn plan_foreign_prepayment(
        &mut self,
        capability: &fa_journal::Capability,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPrepaymentRequest,
        prepay_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::PlannedForeignPrepayment> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_foreign_prepayment(
            &purposes, capability, template, request, prepay_rate_oid, &mut budget,
        )))
    }

    /// Plan a foreign-currency purchase prepayment inside the holder's own
    /// confined draft without requiring whole-book Read authority (`fa-txgy.4` /
    /// `fa-txgy.7`).
    pub fn plan_foreign_prepayment_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPrepaymentRequest,
        prepay_rate_oid: fa_model::Oid,
    ) -> Outcome<crate::PlannedForeignPrepayment> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_prepayment_in_draft(
                &purposes, capability, name, template, request, prepay_rate_oid, &mut budget,
            )
        ))
    }

    /// Plan a foreign-currency purchase recognition entry (unpaid, partially
    /// prepaid, or fully prepaid) under ASC 830-20 (`fa-txgy.4`).
    pub fn plan_foreign_purchase_recognition(
        &mut self,
        capability: &fa_journal::Capability,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::PlannedForeignPurchase> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_purchase_recognition(
                &purposes, capability, template, request, recognition_rate_oid, &mut budget,
            )
        ))
    }

    /// Plan a foreign-currency purchase recognition entry inside the holder's
    /// own confined draft without requiring whole-book Read authority
    /// (`fa-txgy.4` / `fa-txgy.7`).
    pub fn plan_foreign_purchase_recognition_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        template: fa_model::EntryPayload,
        request: &crate::ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::PlannedForeignPurchase> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.plan_foreign_purchase_recognition_in_draft(
                &purposes, capability, name, template, request, recognition_rate_oid, &mut budget,
            )
        ))
    }

    /// Exact functional-currency period activity at a retained journal prefix.
    /// Pending holds stay separate. This is not cumulative stock or a certificate.
    pub fn functional_period_activity(
        &mut self,
        capability: &fa_journal::Capability,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::FunctionalFold> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_period_activity(
            &purposes, capability, period_code, known_at,
        )))
    }

    /// Cumulative functional-currency stock through `effective_through` at
    /// one retained prefix, with outstanding pending holds kept separate.
    pub fn functional_balance_as_of(
        &mut self,
        capability: &fa_journal::Capability,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::FunctionalStockFold> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_balance_as_of(
            &purposes, capability, effective_through, known_at,
        )))
    }

    /// Functional-currency trial balance with its historical account metadata.
    /// Select one period's activity, stock through one period end, or a civil date.
    pub fn functional_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::FunctionalTrialBalance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_trial_balance(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Certify exact retained functional valuations, original Rate evidence and
    /// the selected journal prefix under current whole-book Read and Produce.
    pub fn certify_functional_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_trial_balance(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Certify a functional trial balance at an instant resolved by retained
    /// TimeEvidence; the certificate keeps the original tick brackets.
    pub fn certify_functional_trial_balance_at_instant(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_trial_balance_at_instant(
            &purposes, capability, selection, requested_utc_ns,
        )))
    }

    /// Functional carrying values for one historical dimension subtree,
    /// preserving the original entity cells and pending column.
    pub fn functional_dimension_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::FunctionalDimensionTrialBalance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_dimension_trial_balance(
            &purposes, capability, selection, known_at, dimension, value,
        )))
    }

    /// Certify exact functional values and the historical dimension hierarchy.
    pub fn certify_functional_dimension_trial_balance(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_dimension_trial_balance(
            &purposes, capability, selection, known_at, dimension, value,
        )))
    }

    /// Certify a functional dimension report at retained TimeEvidence brackets.
    pub fn certify_functional_dimension_trial_balance_at_instant(
        &mut self,
        capability: &fa_journal::Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
        dimension: &str,
        value: &str,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_dimension_trial_balance_at_instant(
            &purposes, capability, selection, requested_utc_ns, dimension, value,
        )))
    }
}
