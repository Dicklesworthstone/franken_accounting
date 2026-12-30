use asupersync::fs::Vfs;
use fa_journal::{PostRequest, Posted};
use fa_model::Erasable;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{AsyncBook, ScratchReplayMode, seal, sweep_request};
use crate::book::{BookError, BookKeys, Entropy, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    pub async fn post(&mut self, cx: &PurposeContexts, req: PostRequest) -> Outcome<Posted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(
            fa_journal::post_carrying(&mut self.db, cx, &self.context, req, &mut self.carried)
                .await?,
        )
    }

    /// What this exact request already recorded, without posting anything:
    /// `None` while its key is free, the entry for a repeat, and the key
    /// conflict for any other content. A plan refuses a recorded request, so
    /// ask this before planning one.
    pub async fn recorded_post(
        &mut self,
        cx: &PurposeContexts,
        req: PostRequest,
    ) -> Outcome<Option<Posted>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::recorded_post(&mut self.db, cx, &self.context, req).await?)
    }

    /// Compute the review digests for `name` using the closed non-housekeeping
    /// effective-position rule (`fa-r8zg.43` item 4).
    pub async fn draft_review_digest(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
    ) -> Outcome<Option<fa_journal::draft::DraftReviewDigest>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::draft::draft_review_digest(&mut self.db, cx, &self.context, name).await?)
    }

    /// Commit one entry or retain a catalog-admitted refusal under its key.
    /// A recorded refusal is a separate authorized commit with no entry.
    pub async fn post_recording_refusal(
        &mut self,
        cx: &PurposeContexts,
        req: PostRequest,
    ) -> Outcome<fa_journal::PostOutcome> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_recording_refusal(&mut self.db, cx, &self.context, req).await?)
    }

    /// Post a correction: the exact Reversal of a target and its corrected
    /// Replacement, both or neither, at one commit sequence (plan §8.2,
    /// FA-INV-08.replacement-paired).
    pub async fn post_replacement_pair(
        &mut self,
        cx: &PurposeContexts,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Outcome<(Posted, Posted)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_replacement_pair(
            &mut self.db,
            cx,
            &self.context,
            reversal,
            replacement,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Rehearse both correction members under one native transaction, then abort.
    /// Daily quotas need retained creation history already loaded; use
    /// `plan_replacement_with_history` after opening a checkpointed book.
    pub fn plan_replacement(
        &mut self,
        cx: &PurposeContexts,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_replacement(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            reversal,
            replacement,
            Some(&mut self.carried),
        )?)
    }

    /// Rehearse the pair after admitted hydration of any daily-quota history.
    /// Both members consume only staged budget, discarded with the rehearsal.
    pub async fn plan_replacement_with_history(
        &mut self,
        cx: &PurposeContexts,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_replacement_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            reversal,
            replacement,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Reproduce and atomically publish a joint correction plan under current authority.
    pub async fn commit_replacement_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<(Posted, Posted)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_replacement_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Read the witnessed availability for a balancing approval review. The
    /// result is a sealed-input candidate, never an executable posting plan.
    pub fn review_balancing(
        &mut self,
        cx: &PurposeContexts,
        proposal: fa_model::EntryPayload,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::limit::review_balancing(
            &mut self.db,
            cx,
            &self.context,
            proposal,
            capability.clone(),
        )?)
    }

    /// Run the real posting preparation under the caller's transaction
    /// context, then abort it. No runtime or authority is created here.
    pub fn plan(
        &mut self,
        cx: &PurposeContexts,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_post(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            intent,
            Some(&mut self.carried),
        )?)
    }

    /// Rehearse an intent after loading any retained creation history required
    /// by its daily quota. Admission precedes history loading; no Entry or
    /// usage cell is published by planning.
    pub async fn plan_with_history(
        &mut self,
        cx: &PurposeContexts,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_post_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            intent,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Revalidate and atomically publish a portable plan with its retained
    /// graph certificate. Authority is supplied by this caller, never taken
    /// from the artifact, and all I/O retains the caller's purpose contexts.
    pub async fn commit_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Posted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Rehearse all batch members in one carried transaction, then abort.
    /// Later members observe earlier staged effects. Daily quota history
    /// must already be available; use `plan_batch_with_history` after open.
    pub fn plan_batch(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_batch(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            Some(&mut self.carried),
        )?)
    }

    /// Admit and hydrate daily-quota history before a zero-write batch rehearsal.
    pub async fn plan_batch_with_history(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_batch_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Authenticate and re-admit an exact batch plan under current authority.
    /// All entries, the outcome and the retaining certificate publish together.
    pub async fn commit_batch_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_batch_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Commit an atomic batch (plan §5.8) under the caller's capability:
    /// every member through the posting pipeline in one transaction, with
    /// the batch's IntentOutcome; an identical retry returns that outcome.
    pub async fn post_batch(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_batch_carrying(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            &mut self.carried,
        )
        .await?)
    }

    pub async fn post_balancing(
        &mut self,
        cx: &PurposeContexts,
        req: PostRequest,
        leg: u16,
    ) -> Outcome<fa_journal::Balanced> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_balancing(
            &mut self.db,
            cx,
            &self.context,
            req,
            leg,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Holds due at the latest committed tick, still reserved until a
    /// resolution commits (plan §5.4).
    pub fn due_holds(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::DueHold>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::due_holds(db, None)?))
    }

    /// Live scheduled reversals and their `Due`, `Waiting`, or `Blocked`
    /// status under the latest committed tick (plan §7.6).
    pub fn due_reversals(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::DueReversal>, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::due_reversals(db, book)?))
    }

    /// Every live scheduled reversal with its status, including those that
    /// wait for the book's clock (`fa-r8zg.33`), as the scheduler sees them.
    /// It reads every entry.
    pub fn reversal_schedules_status(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::DueReversal>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::reversal_schedules_status(db, book, None)?)
        })
    }

    /// The scheduled reversals `transition` would close out of the period
    /// ([`fa_journal::reversals_left_out`]), under the authority that plans
    /// or commits that transition.
    pub fn reversals_left_out(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
        transition: fa_time::PeriodTransition,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DueReversal>> {
        self.query(cx, |db, book| {
            if let Err(refusal) = fa_journal::period::admit_transition_plan(
                db,
                book,
                period_code,
                transition,
                capability.holder(),
                capability,
            )? {
                return Ok(Err(refusal));
            }
            Ok(Ok(fa_journal::reversals_left_out(
                db,
                book,
                period_code,
                transition,
            )?))
        })
    }

    /// The day the book's clock has reached, or why it gives none.
    pub fn clock_day(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Result<fa_time::DateDay, fa_journal::ClockWaitReason>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::clock_day(db)?))
    }

    /// Where the book's clock has stopped, if it has (plan §7.1a).
    pub fn clock_gap(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Option<fa_journal::sweep::ClockGap>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::sweep::clock_gap(db, None)?))
    }

    /// The book's latest committed TimeEvidence tick, if any (plan §7.1a).
    pub fn latest_tick(&self, cx: &PurposeContexts) -> Result<Option<fa_journal::Tick>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::latest_tick(db)?))
    }

    /// The latest corroborated TimeEvidence tick known at recorded frontier
    /// `at` (fa-psz): its `TimeControl` entry carries `monotonic_ok`.
    pub fn corroborated_tick_at(
        &self,
        cx: &PurposeContexts,
        at: CommitSeq,
    ) -> Result<Option<fa_journal::Tick>, BookError> {
        self.query(cx, |db, _| {
            Ok(fa_journal::sweep::latest_corroborated_tick(db, Some(at))?)
        })
    }

    /// The clock record a timed hold committed at `seq` counts from (plan
    /// §5.4): the latest corroborated tick of the strictly preceding prefix,
    /// else its latest tick. Its deadline is this tick's instant plus the
    /// hold's `timeout_ns`.
    pub fn hold_anchor(
        &self,
        cx: &PurposeContexts,
        seq: CommitSeq,
    ) -> Result<Option<fa_journal::Tick>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::sweep::tick_before(db, seq)?))
    }

    /// Journal the caller's daemon-clock observation as TimeEvidence.
    /// The capability's holder is the principal; the kernel enforces the
    /// `witness` authority and monotonicity law. This adapter reads no clock.
    /// Repeating the same observation returns its recorded outcome.
    pub async fn record_tick(
        &mut self,
        cx: &PurposeContexts,
        observed_utc_ns: u64,
        monotonic_ok: bool,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let source = fa_journal::sweep::SOURCE_DAEMON_CLOCK;
        self.journal_tick(cx, observed_utc_ns, source, monotonic_ok, None, capability)
            .await
    }

    /// Journal one command's own clock observation as TimeEvidence. Only
    /// [`crate::Book::record_command_tick`], which takes and judges the two
    /// samples, calls it, so no caller can hand it an instant.
    pub(crate) async fn record_command_tick(
        &mut self,
        cx: &PurposeContexts,
        observed_utc_ns: u64,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let source = fa_journal::sweep::SOURCE_COMMAND_CLOCK;
        self.journal_tick(cx, observed_utc_ns, source, true, None, capability)
            .await
    }

    /// Journal the clock observation with which the capability's holder
    /// confirms a clock gap, and why. Only
    /// [`crate::Book::confirm_clock_gap`], which takes and judges the two
    /// samples, calls it, so no caller can hand it an instant.
    pub(crate) async fn confirm_clock_gap(
        &mut self,
        cx: &PurposeContexts,
        observed_utc_ns: u64,
        reason: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let source = fa_journal::sweep::SOURCE_CONFIRMED_CLOCK;
        self.journal_tick(cx, observed_utc_ns, source, true, Some(reason), capability)
            .await
    }

    async fn journal_tick(
        &mut self,
        cx: &PurposeContexts,
        observed_utc_ns: u64,
        source: u8,
        monotonic_ok: bool,
        reason: Option<&str>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let (clock, key) = match source {
            fa_journal::sweep::SOURCE_COMMAND_CLOCK => ("command", "command-tick"),
            fa_journal::sweep::SOURCE_CONFIRMED_CLOCK => ("confirmed", "confirmed-tick"),
            _ => ("daemon", "tick"),
        };
        let reason = reason.map_or_else(String::new, |reason| {
            format!("; clock gap confirmed: {reason}")
        });
        let description = self.seal_text(
            cx,
            &format!(
                "time evidence: the {clock} clock observed {observed_utc_ns} ns (monotonic_ok {monotonic_ok}){reason}"
            ),
        )?;
        let req = fa_journal::TickRequest {
            observed_utc_ns,
            source,
            monotonic_ok,
            principal_ref: capability.holder(),
            capability: capability.clone(),
            idempotency_key: format!("{key}:{observed_utc_ns}").into_bytes(),
            description,
        };
        Ok(fa_journal::record_tick(&mut self.db, cx, &self.context, req).await?)
    }

    /// Expire at most `max_batch` due holds in one transaction as the
    /// capability's System principal (plan §5.4). `Ok(Ok(None))` means no
    /// tick or nothing due. A sealing failure aborts the transaction.
    pub async fn sweep_expiry(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        self.sweep_expiry_with_crash(cx, capability, max_batch, None)
            .await
    }

    /// [`Self::sweep_expiry`] through the substrate's commit crash-point
    /// seam, for the lab campaign that crashes an expiry batch's
    /// publication and reopens the book (fa-0fl). `None` is `sweep_expiry`.
    #[doc(hidden)]
    pub async fn sweep_expiry_with_crash(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        self.sweep_expiry_observed(cx, capability, max_batch, crash_at)
            .await
            .map(|outcome| outcome.map(|(batch, _)| batch))
    }

    /// Expire through the ordinary admitted transaction and retain its actual
    /// discovery/validation work. These counts exclude index maintenance,
    /// reversal discovery and recurring-post discovery.
    pub async fn sweep_expiry_with_witness(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        self.sweep_expiry_observed(cx, capability, max_batch, None)
            .await
    }

    async fn sweep_expiry_observed(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep::sweep_batch_with_crash_and_witness(
            &mut self.db,
            cx,
            book,
            &req,
            &mut describe,
            crash_at,
        )
        .await?)
    }

    /// Examine at most `max_batch` reached schedules in one transaction,
    /// minting admissible reversals and reporting blocked ones (plan §7.6).
    /// The kernel requires the System capability; `Ok(Ok(None))` means
    /// nothing reached. A sealing failure aborts the transaction.
    pub async fn sweep_reversals(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::ReversalBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep_reversals_batch(&mut self.db, cx, book, &req, &mut describe).await?)
    }

    /// Execute a bounded batch of approved fixed monthly occurrences under
    /// the latest corroborated journal tick and current creator authority.
    pub async fn sweep_recurring(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(
            fa_journal::recurring::sweep_recurring_batch(&mut self.db, cx, &self.context, &req)
                .await?,
        )
    }

    /// Execute the same admitted sweep while carrying a verified recurring
    /// prefix. Process state cannot authorize an occurrence or advance a
    /// schedule; every occurrence still uses the ordinary posting pipeline.
    pub async fn sweep_recurring_with_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        history: &mut Option<crate::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(fa_journal::recurring::sweep_recurring_batch_with_history(
            &mut self.db,
            cx,
            &self.context,
            &req,
            history,
        )
        .await?)
    }

    pub(crate) fn preflight_indexed_sweep(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<bool> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(fa_journal::sweep::preflight_indexed_sweep(
            &self.db,
            cx,
            &self.context,
            &req,
        )?)
    }

    /// Sweep expiry, scheduled-reversal, and recurring batches under the
    /// latest tick. Each transaction is bounded by `max_batch`. Executor
    /// expiry after a commit returns completed batches and the stop reason.
    pub async fn sweep(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep(&mut self.db, cx, book, &req, &mut describe).await?)
    }

    /// Advance the disposable paged sweep index over the committed delta stream
    /// to the current head (plan §5.4, §7.6, FA-CFG-02).
    pub async fn advance_sweep_index(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::advance_sweep_index(&mut self.db, cx, &self.context).await?)
    }

    /// Advance the same disposable index, retaining reconstruction provenance.
    pub async fn advance_sweep_index_report(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::sweep::SweepIndexAdvance, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::sweep::advance_sweep_index_report(&mut self.db, cx, &self.context).await?)
    }

    /// Rebuild the disposable paged sweep index from the authoritative journal
    /// at the current head (plan §5.4, §7.6, FA-CFG-02).
    pub async fn rebuild_sweep_index(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::rebuild_sweep_index(&mut self.db, cx, &self.context).await?)
    }

    /// Refold the disposable paged sweep index from the authoritative journal
    /// and report any drift without mutating the book (plan §5.4, §7.6).
    pub fn verify_sweep_index(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexVerification, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::verify_sweep_index(db, book)?))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_migration_proposal(
        &self,
        principal: VId,
        body: &fa_journal::RunBody,
        citations: Vec<fa_model::EvidenceRef>,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        Ok(fa_journal::migration::open_proposal(
            &self.context,
            principal,
            body,
            citations,
            idempotency_key,
            description,
        )?)
    }

    pub async fn open_migration_run(
        &mut self,
        cx: &PurposeContexts,
        body: &fa_journal::RunBody,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::open_run(&mut self.db, cx, &self.context, body, req).await?)
    }

    /// Prepare the immutable source-population control for an existing run.
    pub fn migration_source_proposal(
        &self,
        principal: VId,
        run: &fa_journal::Run,
        manifest: &fa_model::migration_source::SourceManifest,
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        Ok(fa_journal::migration::source_binding_proposal(
            &self.context,
            principal,
            run,
            manifest,
            description,
        )?)
    }

    /// Bind every expected source proposal before any chunk can be staged.
    /// The kernel authenticates the package bytes against their retained
    /// Document and checks the complete declared population in one publication.
    pub async fn bind_migration_source(
        &mut self,
        cx: &PurposeContexts,
        manifest: &fa_model::migration_source::SourceManifest,
        package_bytes: &[u8],
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::migration::bind_source(
            &mut self.db,
            cx,
            &self.context,
            manifest,
            package_bytes,
            req,
        )
        .await?)
    }

    /// The immutable source population at the selected recorded frontier.
    pub fn migration_source_manifest(
        &self,
        cx: &PurposeContexts,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_model::migration_source::SourceManifest>, BookError> {
        self.query(cx, |db, book| {
            let at = fa_registers::resolve_known_at(db, known_at)?;
            Ok(fa_journal::migration::read_source_manifest_at(
                db,
                book.book_id,
                run,
                at,
            )?)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_migration_transition(
        &self,
        cx: &PurposeContexts,
        run: VId,
        control_kind: u8,
        principal: VId,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Outcome<fa_model::EntryPayload> {
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_run_transition(
                db,
                book,
                run,
                control_kind,
                principal,
                idempotency_key,
                description,
            )?)
        })
    }

    /// Rehearse one chunk of a run before its approvals; nothing is published.
    pub async fn rehearse_migration_chunk(
        &mut self,
        cx: &PurposeContexts,
        proposal: fa_model::EntryPayload,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::rehearse_chunk(
            &mut self.db,
            cx,
            &self.context,
            proposal,
            capability.clone(),
            Some(&mut self.carried),
        )
        .await?)
    }

    pub async fn transition_migration_run(
        &mut self,
        cx: &PurposeContexts,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::transition_run(&mut self.db, cx, &self.context, req).await?)
    }

    pub fn migration_run(
        &self,
        cx: &PurposeContexts,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::Run>, BookError> {
        self.query(cx, |db, _| {
            Ok(fa_journal::migration::read_run(db, run, known_at)?)
        })
    }

    pub fn migration_tie_out(
        &self,
        cx: &PurposeContexts,
        run: &fa_journal::Run,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::TieOut, BookError> {
        self.query(cx, |db, book| {
            let seq = fa_registers::resolve_known_at(db, known_at)?;
            Ok(fa_journal::migration::tie_out(db, book, run, seq)?)
        })
    }

    pub(crate) fn admit_whole_book_read(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        let principal = capability.holder();
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::admit_reads(db, book, principal, capability)?.map(|_| ()))
        })
    }

    /// Replay the accounting prefix into a caller-created, empty database
    /// under current whole-book Read authority on the source.
    /// Execution stays on the caller's runtime and context. The scratch
    /// book shares the source's immutable blob store, so its external
    /// documents remain readable while that store is available. Its sealed
    /// fields retain the source book's key; target database keys encrypt
    /// only the new substrate storage. `keys` are the keys `target` was
    /// opened with: the scratch book signs its own checkpoints with their
    /// checkpoint key, never with the source's unless the caller passes the
    /// source's keys, since a checkpoint over a scenario prefix is not the
    /// book's.
    pub async fn replay_into<W: Vfs + Clone>(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        target: Database<W>,
        keys: &BookKeys,
        prefix: Option<CommitSeq>,
        entropy: Entropy,
    ) -> Outcome<(AsyncBook<W, B>, fa_journal::SeqMap)> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        self.replay_into_with_mode(
            cx,
            target,
            keys,
            prefix,
            entropy,
            ScratchReplayMode::ProtectedCoordinates,
        )
        .await
    }

    pub(crate) async fn replay_into_with_mode<W: Vfs + Clone>(
        &mut self,
        cx: &PurposeContexts,
        mut target: Database<W>,
        keys: &BookKeys,
        prefix: Option<CommitSeq>,
        entropy: Entropy,
        mode: ScratchReplayMode,
    ) -> Outcome<(AsyncBook<W, B>, fa_journal::SeqMap)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let replayed = match mode {
            ScratchReplayMode::ProtectedCoordinates => {
                fa_journal::scratch::replay_into(
                    &mut self.db,
                    &mut target,
                    cx,
                    &self.context,
                    prefix,
                )
                .await?
            }
        };
        let map = match replayed {
            Ok(map) => map,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                unit_cutovers: self.unit_cutovers.clone(),
                base_unit: self.base_unit,
                opening_date: self.opening_date,
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                met_entries: std::sync::Mutex::default(),
                principal_key: None,
            },
            map,
        )))
    }

    /// Materialize an existing draft into an owned, empty memory database.
    /// The native factory admits current source reads, preserves publication
    /// coordinates and rehearses all retained plans in one scratch batch.
    /// Its private admission token cannot authorize a write to this book.
    pub(crate) async fn rehearse_draft_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        reviewer: &fa_journal::Capability,
        request: fa_journal::DraftRehearsalRequest,
        entropy: Entropy,
    ) -> Outcome<(AsyncBook<fgdb::MemVfs, B>, fa_journal::DraftRehearsal)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, rehearsal) = match fa_journal::rehearse_draft_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            reviewer,
            request,
        )
        .await?
        {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                unit_cutovers: self.unit_cutovers.clone(),
                base_unit: self.base_unit,
                opening_date: self.opening_date,
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                met_entries: std::sync::Mutex::default(),
                principal_key: None,
            },
            rehearsal,
        )))
    }

    /// Apply the close graph's ordered monetary effects in one owned target. The
    /// current reviewer is admitted on this original source, never on its
    /// historical scratch copy. Each planner still passes native admission.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn rehearse_close_effects_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        reviewer: &fa_journal::Capability,
        request: fa_journal::draft::DraftSequenceRehearsalRequest,
        entropy: Entropy,
        recurring: Option<fa_journal::draft::ReviewedRecurringTask<'_>>,
    ) -> Outcome<(
        AsyncBook<fgdb::MemVfs, B>,
        fa_journal::draft::CloseEffectsRehearsal,
    )> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, rehearsal) = match fa_journal::draft::rehearse_close_effects_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            reviewer,
            request,
            recurring,
        )
        .await?
        {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                unit_cutovers: self.unit_cutovers.clone(),
                base_unit: self.base_unit,
                opening_date: self.opening_date,
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                met_entries: std::sync::Mutex::default(),
                principal_key: None,
            },
            rehearsal,
        )))
    }

    /// Materialize a scenario into an owned, empty memory database (plan
    /// §15.2): the native factory replays this book at `fork_at` and posts
    /// `requests` in order, rehearsing a case-bound class under its private
    /// scratch admission, which cannot authorize a write to this book.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn materialize_scenario_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        fork_at: CommitSeq,
        coordinates: fa_journal::scenario::Coordinates,
        requests: Vec<fa_journal::PostRequest>,
        entropy: Entropy,
    ) -> Result<
        Result<
            (AsyncBook<fgdb::MemVfs, B>, fa_journal::SeqMap, Vec<VId>),
            fa_journal::scenario::MaterializeRefusal,
        >,
        BookError,
    > {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, map, entries) = match fa_journal::scenario::materialize_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            fork_at,
            coordinates,
            requests,
        )
        .await?
        {
            Ok(materialized) => materialized,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                unit_cutovers: self.unit_cutovers.clone(),
                base_unit: self.base_unit,
                opening_date: self.opening_date,
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                met_entries: std::sync::Mutex::default(),
                principal_key: None,
            },
            map,
            entries,
        )))
    }

    /// Independently verify a replay's mapped accounting history.
    pub fn verify_replay<W: Vfs + Clone, C: Vfs + Clone>(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        scratch: &AsyncBook<W, C>,
        map: &fa_journal::SeqMap,
    ) -> Outcome<fa_registers::replay::ReplayVerification> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        if scratch.context.book_id != self.context.book_id {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "books",
                    value: "a replay of a different logical book".into(),
                },
            )));
        }
        self.query(cx, |source, book| {
            Ok(fa_registers::replay::verify_replay(
                source,
                &scratch.db,
                book,
                map,
            )?)
        })
    }
}
