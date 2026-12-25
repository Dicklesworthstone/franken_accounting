//! Entry reads, periods/exports, time ticks and sweeps, chart folds, statements, custom/functional statements, certificates, access logs, and retained report artifacts on [`Book`].

use asupersync::Cx;
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_model::Entry;
use fa_registers::{Fold, TrialBalance};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, Outcome, Store};

impl Book {
    /// Read a committed entry back by its derived identity under whole-book
    /// read authority at HEAD, verifying its digests (Doctrine 8).
    pub fn read_entry(
        &self,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.read_entry(vid, None)
    }

    /// Compute the review digests for draft `name` under current read authority
    /// (`fa-r8zg.43` item 4). Returns `Ok(None)` when the draft has no planned
    /// intents yet.
    pub fn draft_review_digest(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::draft::DraftReviewDigest>> {
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_review_digest(&purposes, name)))
    }

    /// Review the planned entries of `branch` as `capability` may see them:
    /// see [`AsyncBook::review_entries`].
    pub fn review_entries(
        &self,
        capability: &fa_policy::Capability,
        branch: fa_model::Id128,
        proposals: &[&fa_model::EntryPayload],
        warn: std::ops::Range<usize>,
    ) -> Outcome<Vec<crate::ReviewedEntry>> {
        with_store!(&self.store, core => core.review_entries(
            &self.purposes(), capability, branch, proposals, warn,
        ))
    }

    /// Read one explicitly named trunk entry as a posting target under current
    /// `Post` authority. Metadata scope is verified before decoding; absent,
    /// non-entry, and out-of-scope targets all return `None` (Doctrine 8).
    pub fn read_posting_target(
        &mut self,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<Entry>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.read_posting_target(&purposes, capability, vid))
    }

    /// Resolve the `(target_vid, reverse_on)` schedule dates for the minted
    /// targets of an authenticated opening [`fa_journal::TransitionPlan`]
    /// under the `Close` capability that rehearsed it (Doctrine 8).
    pub fn opening_preview_schedule_dates(
        &self,
        capability: &fa_policy::Capability,
        plan: &fa_journal::TransitionPlan,
    ) -> Outcome<Vec<(VId, DateDay)>> {
        with_store!(&self.store, core => {
            core.opening_preview_schedule_dates(&self.purposes(), capability, plan)
        })
    }

    /// Read the `(entry_digest, recorded_at)` metadata of a recorded
    /// period-control entry returned by [`fa_journal::Transitioned`] under
    /// current `Close` or `Reopen` authority (Doctrine 8).
    pub fn period_control_record(
        &self,
        capability: &fa_policy::Capability,
        transition: fa_time::PeriodTransition,
        transitioned: &fa_journal::Transitioned,
    ) -> Outcome<([u8; 32], CommitSeq)> {
        with_store!(&self.store, core => {
            core.period_control_record(&self.purposes(), capability, transition, transitioned)
        })
    }

    /// Read one complete entry at HEAD under `principal`'s current capability.
    /// Each leg must lie within the admitted accounts, and the entry must
    /// satisfy its class, period and effective-date caveats. An entry outside
    /// that scope returns `None`, just like an absent entry. The read does not
    /// change the journal or authorize access to related entries or documents.
    /// Historical and draft-confined capabilities are refused before lookup.
    pub fn read_entry_scoped_at_head(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.read_entry_scoped_at_head(
            &purposes, principal, capability, vid,
        ))
    }

    /// Look up a single monetary publication at HEAD after grant rotation. The
    /// original posting principal and key identify the request; the current
    /// reader's complete entry scope governs its visibility.
    pub fn lookup_posted_entry_at_head(
        &mut self,
        reader: VId,
        capability: &fa_policy::Capability,
        posting_principal: VId,
        key: &[u8],
    ) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.lookup_posted_entry_at_head(
            &purposes, reader, capability, posting_principal, key,
        ))
    }

    /// Every committed entry in this book that supersedes `vid`, in recorded order (Doctrine 8).
    pub fn superseded_by(
        &self,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Vec<fa_model::Supersession>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.superseded_by(&scope.purposes, vid))?,
        ))
    }

    /// Explain the evidence closure for an entry without reading document payload bytes (Doctrine 8).
    pub fn explain_entry_evidence(
        &self,
        capability: &fa_policy::Capability,
        entry_vid: VId,
    ) -> Outcome<Option<fa_journal::EvidenceExplanation>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.explain_entry_evidence(entry_vid)
    }

    /// Explain the complete `SUPERSEDES` lineage component containing `entry_vid`
    /// and its net economic effect under `registries/supersession_kinds.toml` (`fa-oz3`, Doctrine 8).
    pub fn explain_entry_lineage(
        &self,
        capability: &fa_policy::Capability,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_journal::LineageReport>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.explain_entry_lineage(entry_vid, known_at)
    }

    /// Every period of the book in calendar order, with its current state,
    /// under whole-book read authority (Doctrine 8).
    pub fn periods(&self, capability: &fa_policy::Capability) -> Outcome<Vec<PeriodRow>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.periods()
    }

    /// Recorded period-state transitions for `period_code` in commit order (Doctrine 8).
    pub fn period_transitions(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<Vec<fa_journal::PeriodTransitionRecord>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.period_transitions(period_code)
    }

    /// The committed journal at `(known_at, effective_through)` in the
    /// interop shape every `fa-formats` exporter reads (plan §8.6, §15.9).
    pub fn format_journal(
        &self,
        capability: &fa_policy::Capability,
        effective_through: fa_time::DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_formats::FormatJournal> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => core.format_journal(
            &scope.purposes, effective_through, Some(seq)
        ))?))
    }

    /// The FDIC Part 370 input snapshot at end of day `as_of`, as known at
    /// `known_at`, under whole-book read authority (plan §15.6 workflow 3,
    /// bead `fa-p370`; [`crate::part370`]).
    pub fn part370_book(
        &self,
        as_of: fa_time::DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_formats::part370::Part370BankBook> {
        with_store!(&self.store, core => core.part370_book(&self.purposes(), as_of, known_at, capability))
    }

    /// Historical role attribution and Closing-excluded income activity for
    /// XBRL v2. Current whole-book read authority precedes source observation.
    pub fn xbrl_report_inputs(
        &self,
        effective_through: fa_time::DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_formats::xbrl::XbrlReportInputs> {
        with_store!(&self.store, core => core.xbrl_report_inputs(&self.purposes(), effective_through, known_at, capability))
    }

    /// Where `AS ORIGINALLY REPORTED` pins `period_code`'s reads (plan §7.4):
    /// the known-at of the certificate its first StatementIssuance issued,
    /// else its first Lock transition.
    pub fn originally_reported(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_journal::OriginallyReported> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(&[period_code], None)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.originally_reported(&scope.purposes, period_code))
    }

    /// Timed holds reached by the latest committed tick and still pending (Doctrine 8).
    pub fn due_holds(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DueHold>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.due_holds()
    }

    /// Scheduled reversals reached by the latest tick, with their status (Doctrine 8).
    pub fn due_reversals(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DueReversal>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.due_reversals()
    }

    /// Every live scheduled reversal with its status, including those that
    /// wait for the book's clock (`fa-r8zg.33`, Doctrine 8).
    pub fn reversal_schedules_status(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DueReversal>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.reversal_schedules_status()
    }

    /// The scheduled reversals dated in `period_code` that `transition` (a
    /// soft close or a close) would leave out, because the journal does not
    /// hold them (`fa-r8zg.33`). It needs the authority that plans or commits
    /// the transition. [`Book::admit_close_over_reversals`] judges them.
    pub fn reversals_left_out(
        &self,
        period_code: &str,
        transition: fa_time::PeriodTransition,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DueReversal>> {
        with_store!(&self.store, core => core.reversals_left_out(
            &self.purposes(), period_code, transition, capability,
        ))
    }

    /// The note that the holder of `capability` recorded with this transition
    /// under `idempotency_key` when it accepted missing reversals for
    /// `reason`; `None` when it recorded no such transition. An exact retry
    /// repeats it, because the reversals it names are those of that day.
    pub fn recorded_close_note(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
        transition: fa_time::PeriodTransition,
        idempotency_key: &[u8],
        reason: &str,
    ) -> Outcome<Option<String>> {
        with_store!(&self.store, core => core.recorded_close_note(
            &self.purposes(), capability, period_code, transition, idempotency_key, reason,
        ))
    }

    /// [`Book::transition_period`] whose control entry also says `note`, as
    /// [`Book::admit_close_over_reversals`] words it.
    #[allow(clippy::too_many_arguments)]
    pub fn transition_period_noted(
        &mut self,
        period_code: &str,
        t: fa_time::PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
        note: Option<&str>,
    ) -> Outcome<fa_journal::Transitioned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_period_noted(
            &purposes, period_code, t, principal, reason_code, idempotency_key, capability, note,
        )))
    }

    /// [`Book::plan_transition`] for a soft close or close that leaves
    /// scheduled reversals out: the proposal its approvers bind says `note`.
    /// The caller has passed [`Book::admit_close_over_reversals`], which
    /// applies the same planning authority.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_transition_noted(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
        t: fa_time::PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        note: &str,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        if let Err(refusal) = with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::period::admit_transition_plan(
                db, book, period_code, t, principal, capability,
            )?)
        }))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.plan_transition_noted(
            &purposes, period_code, t, principal, reason_code, idempotency_key, Some(note),
        ))
    }

    /// The day the book's clock has reached: the civil day of its latest
    /// tick, or why that tick gives no day (Doctrine 8).
    pub fn clock_day(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Result<DateDay, fa_journal::ClockWaitReason>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.clock_day()
    }

    /// Where the book's clock has stopped, if it has (plan §7.1a): only a
    /// person's [`Book::confirm_clock_gap`] starts it again.
    pub fn clock_gap(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::sweep::ClockGap>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.clock_gap(&scope.purposes))?,
        ))
    }

    /// The latest committed TimeEvidence tick, if any.
    pub fn latest_tick(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::Tick>> {
        self.latest_tick_with(&self.root, capability)
    }

    /// Read the latest tick under the caller's serving context and authority.
    pub fn latest_tick_with(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.admit_whole_book_read(cx, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.latest_tick(&scope.purposes))?,
        ))
    }

    /// The latest corroborated TimeEvidence tick known at recorded frontier
    /// `at` (Doctrine 8): what a rendering of a report read at `at` is dated
    /// by, so the same report renders to the same bytes whenever it is rendered.
    pub fn corroborated_tick_at(
        &self,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.corroborated_tick_at(at)
    }

    /// Read the corroborated tick at `at` under the caller's serving context
    /// and authority.
    pub fn corroborated_tick_at_with(
        &self,
        cx: &Cx,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.admit_whole_book_read(cx, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.corroborated_tick_at(&scope.purposes, at))?,
        ))
    }

    /// The clock record a timed hold committed at `seq` counts from (plan
    /// §5.4, fa-o9b7): its deadline is this tick's instant plus the hold's
    /// `timeout_ns`. `None` only before the book's first tick.
    pub fn hold_anchor(
        &self,
        capability: &fa_policy::Capability,
        seq: CommitSeq,
    ) -> Outcome<Option<fa_journal::Tick>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.hold_anchor(&scope.purposes, seq))?,
        ))
    }

    /// Journal the caller's clock observation under its context and
    /// capability. This adapter reads no clock and creates no runtime.
    pub async fn record_tick(
        &mut self,
        cx: &Cx,
        observed_utc_ns: u64,
        monotonic_ok: bool,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.record_tick(
            &purposes, observed_utc_ns, monotonic_ok, capability,
        ).await)
    }

    /// Journal this host's clock as TimeEvidence for a caller that lives for
    /// one command (`fa sweep now` without a daemon, plan §7.1a). It reads
    /// the clock itself, twice, and records the second reading only if the
    /// monotonic timer agrees with the time between them; no caller can
    /// supply an instant. Two readings that disagree record nothing
    /// (FA-REF-144). The kernel still judges the tick against the book's
    /// earlier ones and may mark it uncorroborated: read the returned tick.
    pub fn record_command_tick(
        &mut self,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let observed_utc_ns = match self.read_host_clock()? {
            Ok(observed) => observed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.record_command_tick(&purposes, observed_utc_ns, capability)
        ))
    }

    /// Confirm that the book's [`fa_journal::sweep::ClockGap`] really passed
    /// (plan §7.1a, `fa-r8zg.56`): read this host's clock like
    /// [`Book::record_command_tick`] and journal the reading, under the
    /// person who holds `capability` and with their reason, as the clock's
    /// new corroborated baseline. The kernel refuses anyone but a person, a
    /// book whose clock has no gap, and a reading that does not follow the
    /// book's latest one within the limit; each refusal writes nothing.
    pub fn confirm_clock_gap(
        &mut self,
        reason: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let observed_utc_ns = match self.read_host_clock()? {
            Ok(observed) => observed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.confirm_clock_gap(&purposes, observed_utc_ns, reason, capability)
        ))
    }

    /// This host's UTC clock, read twice; refused (FA-REF-144) when the
    /// monotonic timer disagrees with the time between the two readings.
    fn read_host_clock(&self) -> Outcome<u64> {
        let (sample, agreed) = self
            .runtime
            .block_on(crate::clock::observe_twice(
                &self.root,
                crate::clock::COMMAND_SAMPLE_INTERVAL_NS,
                crate::clock::COMMAND_CLOCK_DRIFT_NS,
            ))
            .map_err(BookError::Clock)?;
        if !agreed {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::TICK_UNCORROBORATED,
                fa_journal::exit::REFUSAL,
                format!(
                    "this host's UTC clock and its monotonic timer disagreed by more than {} ms over two readings {} ms apart, so no time was recorded",
                    crate::clock::COMMAND_CLOCK_DRIFT_NS / 1_000_000,
                    crate::clock::COMMAND_SAMPLE_INTERVAL_NS / 1_000_000,
                ),
                "plan §7.1a (a journaled tick is a judged observation of the host's clock)",
                "let the host's clock settle (a time-sync step is the usual cause), then run the command again",
            )));
        }
        Ok(Ok(sample.utc_ns))
    }

    /// Expire at most `max_batch` due holds under the caller's context and
    /// the book's System capability, through the shared async core.
    pub async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_expiry(&purposes, capability, max_batch).await)
    }

    /// The admitted expiry batch and its actual discovery/validation reads,
    /// excluding index maintenance and other timed-work families.
    pub async fn sweep_expiry_with_witness(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_expiry_with_witness(
            &purposes, capability, max_batch,
        ).await)
    }

    /// Examine at most `max_batch` reached schedules under the caller's
    /// context, minting admissible reversals and reporting blocked ones.
    pub async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::ReversalBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_reversals(&purposes, capability, max_batch).await)
    }

    /// Execute one bounded set of approved recurring occurrences reached by
    /// the latest committed tick, preserving typed blocked-occurrence reports.
    pub async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<crate::RecurringBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_recurring(&purposes, capability, max_batch).await)
    }

    /// The same recurring sweep with a daemon-owned verified lifecycle prefix.
    /// The kernel binds reuse to the native commit marker and rechecks current
    /// authority; a relevant change forces the authoritative full fold.
    pub async fn sweep_recurring_with_history(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
        history: &mut Option<crate::RecurringHistory>,
    ) -> Outcome<Option<crate::RecurringBatch>> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep_recurring_with_history(
            &purposes, capability, max_batch, history,
        ).await)
    }

    /// Drain expiry, reversal, and recurring batches under the latest tick.
    /// Each batch commits separately. If the executor expires after a
    /// commit, the result includes the completed batches and why it stopped.
    pub async fn sweep(
        &mut self,
        cx: &Cx,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.sweep(&purposes, capability, max_batch).await)
    }

    /// Drain expiry, reversal, and recurring batches synchronously under this
    /// book's runtime and the supplied System capability (`fa sweep now`,
    /// plan §5.4, §7.6, FA-CFG-02), advancing the disposable sweep index to
    /// the resulting head while the capability authorizes the sweep.
    pub fn sweep_now(
        &mut self,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        Ok(self
            .sweep_now_with_index_watermark(capability, max_batch)?
            .map(|(swept, _)| swept))
    }

    /// Run a manual sweep and return the source frontier confirmed by its
    /// final index maintenance. The watermark is absent when that maintenance
    /// did not run, including when the executor expired during the sweep.
    pub fn sweep_now_with_index_watermark(
        &mut self,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(fa_journal::Swept, Option<CommitSeq>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(async {
            let has_corroborated_tick =
                match core.preflight_indexed_sweep(&purposes, capability, max_batch)? {
                    Ok(has_tick) => has_tick,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            // Index publication moves the frontier. Keep a finite capability's
            // recorded lifetime available for the sweep itself.
            if has_corroborated_tick && capability.expires_at().is_none() {
                core.advance_sweep_index(&purposes).await?;
            }
            let swept = match core.sweep(&purposes, capability, max_batch).await? {
                Ok(swept) => swept,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let index_through = if swept.stopped.is_none()
                && (has_corroborated_tick
                    || !swept.expiry.is_empty()
                    || !swept.reversals.is_empty()
                    || !swept.recurring.is_empty())
            {
                Some(core.advance_sweep_index(&purposes).await?.through)
            } else {
                None
            };
            Ok(Ok((swept, index_through)))
        }))
    }

    /// [`Book::advance_sweep_index`] under the caller's context, for timed work
    /// already running inside a serving region (the `fad` timer cycle).
    pub async fn advance_sweep_index_with(
        &mut self,
        cx: &Cx,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_sweep_index(&purposes).await)
    }

    /// Advance under the caller's context and retain reconstruction provenance.
    pub async fn advance_sweep_index_report(
        &mut self,
        cx: &Cx,
    ) -> Result<fa_journal::sweep::SweepIndexAdvance, BookError> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_sweep_index_report(&purposes).await)
    }

    /// Advance the disposable paged sweep index over the committed delta stream
    /// to the current head (plan §5.4, §7.6, FA-CFG-02).
    pub fn advance_sweep_index(&mut self) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_sweep_index(&purposes)))
    }

    /// Rebuild the disposable paged sweep index from the authoritative journal
    /// at the current head (plan §5.4, §7.6, FA-CFG-02).
    pub fn rebuild_sweep_index(&mut self) -> Result<fa_journal::SweepIndexState, BookError> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_sweep_index(&purposes)))
    }

    /// Refold the disposable paged sweep index from the authoritative journal
    /// and report any drift without mutating the book (plan §5.4, §7.6).
    pub fn verify_sweep_index(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::SweepIndexVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_sweep_index(&scope.purposes))?,
        ))
    }

    /// Every account of the chart, sorted by code, under whole-book read
    /// authority (Doctrine 8).
    pub fn accounts(&self, capability: &fa_policy::Capability) -> Outcome<Vec<AccountRow>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.accounts()
    }

    /// The journaled chart at a recorded prefix under current read
    /// authority: accounts, effectivity, parents and children (plan §4.3).
    pub fn chart_at(
        &self,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ChartSnapshot> {
        with_store!(&self.store, core =>
            core.chart_at(&self.purposes(), known_at, capability)
        )
    }

    /// Accounts from a recorded chart prefix under current read authority.
    pub fn accounts_at(
        &self,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<AccountRow>> {
        with_store!(&self.store, core =>
            core.accounts_at(&self.purposes(), known_at, capability)
        )
    }

    /// Lint a statement definition against the chart, and the roles its
    /// accounts held, at `known_at` under current whole-book read authority
    /// (`fa statement lint`; plan §12.1, FA-INV-04): the chart a statement
    /// folds at that frontier.
    pub fn lint_statement(
        &self,
        definition: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::StatementLintReport> {
        let chart = match self.chart_at(known_at, capability)? {
            Ok(chart) => crate::statements::StatementChart::of(&chart),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let roles = match self.account_roles(Some(known_at), capability)? {
            Ok((_, roles)) => crate::statements::role_map(&roles),
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(crate::statements::lint(definition, &chart, &roles))
    }

    /// The register fold of one period (plan §5.3, Doctrine 8).
    pub fn fold_period(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<Fold> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.fold_period(period_code)
    }

    /// The register fold of each period, in order, from one read of the
    /// journal: each equals that period's [`Book::fold_period`].
    pub fn fold_periods(
        &self,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Fold>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(period_codes, None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.store, core => core.fold_periods(&scope.purposes, period_codes))?,
        ))
    }

    /// Certify a trial balance without writing to the book (Doctrine 8).
    /// Retain the returned canonical certificate bytes to replay the exact
    /// historical report.
    pub fn certify_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.certify_trial_balance(selection, known_at)
    }

    /// Certify a trial balance, balance explanation or open-item report at one
    /// retained sequence (Doctrine 8). Creating the certificate does not write
    /// to the book. This requires resident history. After reopening a directory
    /// use [`Self::certify_report_with_history`] for historical or functional
    /// reports.
    pub fn certify_report(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.certify_report(selection, known_at)
    }

    /// Authenticate and load retained sources before certifying at the
    /// requested sequence. Requires whole-book Read and Produce authority.
    /// The mutable borrow is for the history window. No entry is written.
    pub fn certify_report_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_report_with_history(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Evaluate an exact financial statement and optional comparative from
    /// authoritative journal payloads, without publishing any object (Doctrine 8).
    pub fn statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.statement(selection, known_at)
    }

    /// Prepare a company layout for two independent approvers. The review
    /// binds its exact bytes and the complete historical chart partition.
    pub fn plan_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        definition: fa_statements::custom::CustomStatementDefinition,
        effective_from: DateDay,
        key: &[u8],
    ) -> Outcome<crate::statement_definition::StatementDefinitionPlan> {
        with_store!(&self.store, core => core.plan_statement_definition(
            &self.purposes(), capability, definition, effective_from, key,
        ))
    }

    /// Atomically retain a reviewed layout and its approved activation.
    pub fn activate_statement_definition(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::statement_definition::StatementDefinitionPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::statement_definition::ActivatedStatementDefinition> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_statement_definition(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Lint an editable company layout against one admitted historical chart.
    pub fn lint_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        definition: &fa_statements::custom::CustomStatementDefinition,
        known_at: CommitSeq,
    ) -> Outcome<fa_statements::custom::StatementLintReport> {
        with_store!(&self.store, core => core.lint_statement_definition(
            &self.purposes(), capability, definition, known_at,
        ))
    }

    /// Resolve the layout activated for a name and effective reporting date.
    pub fn active_statement_definition(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::statement_definition::ActivatedStatementDefinition>> {
        with_store!(&self.store, core => core.active_statement_definition(
            &self.purposes(), capability, name, day, known_at,
        ))
    }

    /// Enumerate every approved company layout at an admitted historical
    /// coordinate, ordered by name and bound to its immutable activation.
    pub fn active_statement_definitions(
        &self,
        capability: &fa_policy::Capability,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Vec<crate::statement_definition::ActivatedStatementDefinition>> {
        with_store!(&self.store, core => core.active_statement_definitions(
            &self.purposes(), capability, day, known_at,
        ))
    }

    /// Admit cash-policy input reads or publication under the same native
    /// authority law as preparation and activation.
    pub fn admit_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        preview: bool,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_cash_flow_policy(
            &self.purposes(), capability, preview,
        ))
    }

    /// Prepare an immutable cash classification for two independent approvers.
    pub fn plan_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        definition: fa_model::CashFlowPolicyDefinition,
        effective_from: DateDay,
        key: &[u8],
    ) -> Outcome<crate::cash_flow_policy_activation::CashFlowPolicyPlan> {
        with_store!(&self.store, core => core.plan_cash_flow_policy(
            &self.purposes(), capability, definition, effective_from, key,
        ))
    }

    /// Publish the exact reviewed classification and its immutable activation.
    pub fn activate_cash_flow_policy(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::cash_flow_policy_activation::CashFlowPolicyPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_cash_flow_policy(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Resolve one approved policy for a complete interval at a recorded prefix.
    pub fn active_cash_flow_policy(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
        from: DateDay,
        through: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy>> {
        with_store!(&self.store, core => core.active_cash_flow_policy(
            &self.purposes(), capability, name, from, through, known_at,
        ))
    }

    pub fn custom_statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        with_store!(&self.store, core => core.custom_statement(
            &self.purposes(), capability, selection, known_at,
        ))
    }

    pub fn certify_custom_statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        with_store!(&self.store, core => core.certify_custom_statement(
            &self.purposes(), capability, selection, known_at,
        ))
    }

    /// Evaluate an approved company layout using retained functional amounts,
    /// with current authority and the complete historical source available.
    pub fn functional_custom_statement(
        &mut self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_custom_statement(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Retain the approved layout, original valuations and optional presented
    /// view in a functional custom report certificate.
    pub fn certify_functional_custom_statement(
        &mut self,
        capability: &fa_policy::Capability,
        selection: crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_custom_statement(
            &purposes, capability, selection, known_at,
        )))
    }

    /// Evaluate a statement in the historical book's functional currency.
    /// The admitted whole-book reader receives exact retained valuations;
    /// this hydrates history without publishing or revaluing any entry.
    pub fn functional_statement(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Certify functional stock/activity and comparative columns under
    /// current whole-book Read and Produce authority.
    pub fn certify_functional_statement(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement(
            &purposes, principal, capability, selection, known_at,
        )))
    }

    /// Functional statement certification with retained TimeEvidence brackets.
    pub fn certify_functional_statement_at_instant(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_at_instant(
            &purposes, principal, capability, selection, requested_utc_ns,
        )))
    }

    /// Certify the complete statement definition, chart partition, historical
    /// period columns and exact native-unit amounts without writing the book
    /// (Doctrine 8).
    pub fn certify_statement(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedStatement> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reach = crate::ReportSelection::Statement(Box::new(selection.clone()));
        let seq = match scope.admit_report(&reach, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.certify_statement(&scope.purposes, selection, Some(seq)))
    }

    /// Certify a statement selected by a TimeEvidence instant (Doctrine 8).
    pub fn certify_statement_at_instant(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedStatement> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let instant = match with_store!(&self.store, core => core.resolve_known_at_instant(&scope.purposes, requested_utc_ns))?
        {
            Ok(instant) => instant,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reach = crate::ReportSelection::Statement(Box::new(selection.clone()));
        if let Err(refusal) =
            scope.admit_report(&reach, Some(CommitSeq(instant.resolution.frontier)))?
        {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.certify_statement_at_instant(&scope.purposes, selection, requested_utc_ns))
    }

    /// Evaluate a regulatory schedule (plan §12.6, `fa statement
    /// regulatory`) from authoritative journal payloads, without publishing
    /// any object.
    pub fn regulatory_schedule(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::RegulatorySelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reach = crate::ReportSelection::RegulatorySchedule(Box::new(selection.clone()));
        if let Err(refusal) = scope.admit_report(&reach, known_at)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.regulatory_schedule(&scope.purposes, selection, known_at))
    }

    /// Resolve a UTC instant from retained ticks without reading a clock
    /// (Doctrine 8). Keep the returned frontier and brackets with the resolved
    /// sequence.
    pub fn resolve_known_at_instant(
        &self,
        capability: &fa_policy::Capability,
        requested_utc_ns: u64,
    ) -> Outcome<fa_journal::InstantSelection> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.resolve_known_at_instant(&scope.purposes, requested_utc_ns))
    }

    /// Certify a trial balance selected by a TimeEvidence instant. Replay
    /// preserves its original resolution even after later ticks are recorded (Doctrine 8).
    pub fn certify_trial_balance_at_instant(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let instant = match with_store!(&self.store, core => core.resolve_known_at_instant(&scope.purposes, requested_utc_ns))?
        {
            Ok(instant) => instant,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reach: crate::ReportSelection = selection.clone().into();
        if let Err(refusal) =
            scope.admit_report(&reach, Some(CommitSeq(instant.resolution.frontier)))?
        {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.certify_trial_balance_at_instant(&scope.purposes, selection, requested_utc_ns))
    }

    /// Certify any supported report with the original TimeEvidence frontier
    /// and tick brackets attached to its resolved historical sequence (Doctrine 8).
    pub fn certify_report_at_instant(
        &self,
        capability: &fa_policy::Capability,
        selection: crate::ReportSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let instant = match with_store!(&self.store, core => core.resolve_known_at_instant(&scope.purposes, requested_utc_ns))?
        {
            Ok(instant) => instant,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) =
            scope.admit_report(&selection, Some(CommitSeq(instant.resolution.frontier)))?
        {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.certify_report_at_instant(&scope.purposes, selection, requested_utc_ns))
    }

    /// Replay the report family and exact historical output selected by a
    /// certificate, including its account metadata and any time resolution
    /// (Doctrine 8).
    pub fn replay_report(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::ReportOutput> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.replay_report(certificate)
    }

    /// Reproduce the report at the certificate's fixed known-at sequence,
    /// refusing changed inputs, unavailable history or different output bytes.
    pub fn replay_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let observed_seq = certificate
            .time_selection
            .as_ref()
            .map_or(certificate.known_at, |t| {
                certificate.known_at.max(CommitSeq(t.resolution.frontier))
            });
        if let Err(refusal) = scope.admit_report(&certificate.selection, Some(observed_seq))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.replay_trial_balance(&scope.purposes, certificate))
    }

    pub fn certificate_status(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.certificate_status(&scope.purposes, certificate))
    }

    pub(crate) fn certificate_status_internal(
        &self,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.certificate_status(&self.purposes(), certificate))
    }

    /// Replay a complete report artifact, then check its own accounting scope
    /// for later contributing entries. Cash-flow families require independent
    /// replay expectations; neither a saved producer nor its digest grants
    /// authority. A status check publishes no object.
    ///
    /// Scratch rehearsal families require mutable synchronous replay and
    /// return Current/Changed rather than entry provenance. Use
    /// [`Self::draft_diff_status`] or [`Self::close_run_rehearsal_status`]
    /// for those complete reviews; the async-backed entry-status adapter
    /// cannot infer their freshness from the monetary source alone.
    pub fn report_artifact_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.report_artifact_status(
            &self.purposes(), principal, capability, bytes, expected_digest, expected
        ))
    }

    /// Record one AccessEvent at the current head (plan §9.7, bead fa-7dw).
    pub fn record_access(
        &mut self,
        record: &crate::access_log::AccessRecord,
    ) -> Outcome<crate::access_log::RecordedAccess> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_access(&purposes, record)))
    }

    /// Every AccessEvent recorded after `since`, in recording order.
    pub fn access_log(
        &self,
        capability: &fa_policy::Capability,
        since: CommitSeq,
    ) -> Outcome<Vec<crate::access_log::RecordedAccess>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => self.runtime.block_on(
            core.access_log(&scope.purposes, since)
        ))?))
    }

    /// Read a pinned access-log selection under current whole-book authority.
    pub fn read_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AccessLogRequest,
    ) -> Outcome<crate::AccessLogReport> {
        with_store!(&self.store, core => core.read_access_log(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete selected access events at their original prefix.
    pub fn certify_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AccessLogRequest,
    ) -> Outcome<crate::CertifiedAccessLog> {
        with_store!(&self.store, core => core.certify_access_log(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay against retained native history; the saved producer is not authority.
    pub fn replay_access_log(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AccessLogCertificate,
    ) -> Outcome<crate::AccessLogReport> {
        with_store!(&self.store, core => core.replay_access_log(
            &self.purposes(), principal, capability, certificate
        ))
    }

    pub fn access_log_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AccessLogCertificate,
    ) -> Outcome<crate::AccessLogCertificateStatus> {
        with_store!(&self.store, core => core.access_log_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Persist an immutable certificate under the presented principal's
    /// current `read` and `produce` authority, including on an exact retry.
    /// Retries return the original storage sequence without a write; neither
    /// retention nor retry changes the report's known-at or accounting fold.
    pub fn retain_certificate(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_certificate(&purposes, principal, capability, certificate)))
    }

    /// Load a retained artifact by its full public certificate digest
    /// (Doctrine 8).
    pub fn read_certificate(
        &self,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
    ) -> Outcome<crate::ReportCertificate> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => self.runtime.block_on(core.read_certificate(&scope.purposes, digest)))
    }

    /// Read the original retained artifact under current whole-book authority.
    /// This supports every report family without substituting a nested source.
    /// Storage integrity alone is not a historical replay verdict.
    pub fn read_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
    ) -> Outcome<crate::ReportArtifact> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.read_report_artifact(
            &purposes, principal, capability, digest
        )))
    }

    /// Replay and retain an entire original artifact with current read/produce
    /// authority. Cash and reconciliation families require independent inputs
    /// through `retain_report_artifact_for`. Exact retries publish nothing.
    pub fn retain_report_artifact(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
    ) -> Outcome<crate::RetainedCertificate> {
        self.retain_report_artifact_for(
            principal,
            capability,
            bytes,
            expected_digest,
            crate::ReportArtifactExpectation::AsSupplied,
        )
    }

    /// Retain an artifact only after its full family-specific replay agrees
    /// with the recipient's independent fixed scope and accounting definitions.
    pub fn retain_report_artifact_for(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_report_artifact_for(
            &purposes, principal, capability, bytes, expected_digest, expected
        )))
    }

    /// Keep a scenario diff [`Book::retain_scenario_diff`] has just replayed.
    pub(crate) fn retain_replayed_scenario_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ScenarioDiffCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_scenario_diff(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    pub(crate) fn retain_replayed_draft_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DraftDiffCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_draft_diff(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    pub(crate) fn retain_replayed_close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::CloseRunRehearsalCertificate,
        verified_at: CommitSeq,
    ) -> Outcome<crate::RetainedCertificate> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_replayed_close_run_rehearsal(
            &purposes, principal, capability, certificate, verified_at
        )))
    }

    /// Resolve a retained artifact and replay the full original computation
    /// without changing its historical coordinate or accepting saved authority.
    pub fn replay_retained_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.replay_retained_report_artifact(
            &purposes, principal, capability, digest, expected
        )))
    }

    /// Replay a retained artifact from a cold book under current authority.
    pub fn replay_retained_report_artifact_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        digest: &[u8; 32],
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_retained_report_artifact_with_history(
            &purposes, principal, capability, digest, expected
        )))
    }
}
