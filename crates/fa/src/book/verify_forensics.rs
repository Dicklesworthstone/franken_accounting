//! Verification, balance explanation, search, ledger diff, native queries, forensic procedures, findings, and trial-balance read facade methods on [`Book`].

use fa_registers::{
    AvailabilityVerification, BalanceExplanation, OpenItemVerification, TrialBalance,
};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, Outcome, Store};
#[cfg(doc)]
use crate::AsyncBook;

impl Book {
    /// Refold daily spending cells and immutable admission receipts from native
    /// history. Requires current whole-book read and verify authority; drift is
    /// a finding and never resets the budget.
    pub fn verify_usage(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::UsageVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_usage(&purposes, capability, known_at)
        ))
    }

    /// Compare immutable leg mirrors and topology with canonical entry payloads
    /// (Doctrine 8). `None` selects the current head; an explicit sequence
    /// checks that prefix. Drift is reported without changing the book.
    pub fn verify_projections(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::ProjectionVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_projections(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Preview an explicit leg-projection recovery without writing (fa-avx):
    /// admission first, then the complete native history, then every source
    /// Entry checked against its creation before any change is derived. The
    /// preview is bound to this exact head and partition root.
    pub fn prepare_projection_rebuild(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_projection_rebuild_with_history(&purposes, principal, capability)
        ))
    }

    /// Publish exactly the repair [`Book::prepare_projection_rebuild`]
    /// previewed, in one commit, then recheck projections and open items
    /// independently. Authority is rechecked, and the repair is refused as
    /// stale when the head or the partition root moved since it was prepared.
    pub fn publish_projection_rebuild(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::PreparedProjectionRebuild,
    ) -> Outcome<crate::ProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.publish_projection_rebuild(&purposes, principal, capability, prepared)
        ))
    }

    /// Rebuild every leg mirror and projection edge from the journal in one
    /// commit, then recheck projections and open items independently. A clean
    /// book is a true no-op. Read, verify and schema_change are required, and
    /// no caller value enters the repair.
    pub fn rebuild_projections(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::ProjectionRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rebuild_projections(&purposes, principal, capability)
        ))
    }

    /// Verify native history and preview an explicit common-idempotency
    /// recovery without publishing. Requires current whole-book Read and
    /// SchemaChange authority before loading any retained history. Call
    /// `prepared.abort()` to release a preview without publishing it.
    pub fn prepare_outcome_rebuild(
        &mut self,
        capability: fa_policy::Capability,
    ) -> Outcome<crate::PreparedOutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_outcome_rebuild(&purposes, capability)
        ))
    }

    /// Publish the exact prepared idempotency recovery in one commit. The
    /// original capability, current policy and source head are rechecked;
    /// an already-covered book consumes no sequence.
    pub fn publish_outcome_rebuild(
        &mut self,
        prepared: crate::PreparedOutcomeRebuild,
    ) -> Outcome<crate::OutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.publish_outcome_rebuild(&purposes, prepared)
        ))
    }

    /// Explicitly establish common idempotency coverage from verified native
    /// history. Legacy collisions or rewritten source entries refuse without
    /// publishing any part of the recovery.
    pub fn rebuild_outcomes(
        &mut self,
        capability: fa_policy::Capability,
    ) -> Outcome<crate::OutcomeRebuild> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rebuild_outcomes(&purposes, capability)
        ))
    }

    /// Compare every posted leg's `applied` mirror with the open-item fold
    /// (Doctrine 8).
    pub fn verify_open_items(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<OpenItemVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_open_items(&scope.purposes))?,
        ))
    }

    /// Refold every document claim from the journal and compare it with the
    /// stored one (`fa verify documents`; bead fa-r8zg.38), at the head it
    /// returns first. A difference is a finding, never a repair.
    pub fn verify_document_claims(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<(
        CommitSeq,
        fa_journal::outcome::document_claim::DocumentClaimVerification,
    )> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_document_claims(&scope.purposes))?,
        ))
    }

    /// Rebuild every rule's timeline from its recorded activations and
    /// withdrawals and compare it with the stored one (`fa verify rules`; bead
    /// fa-w0nf), at the head it returns first. A difference is a finding,
    /// never a repair.
    pub fn verify_rule_timelines(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<(CommitSeq, crate::rule::RuleTimelineVerification)> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_rule_timelines(&scope.purposes))?,
        ))
    }

    /// Refold every limited account's `LimitCell` from the journal and
    /// compare it with the stored cell (`fa verify availability`, plan
    /// §5.4–5.5, Doctrine 8). Drift is a finding, never a repair.
    pub fn verify_availability(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<AvailabilityVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_availability(&scope.purposes))?,
        ))
    }

    /// Compare every `Schedule` vertex and `SCHEDULED_BY` mirror with the
    /// journal fold (`fa verify schedules`, plan §7.6). Drift is a finding,
    /// never a repair.
    pub fn verify_schedules(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::ScheduleVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_schedules(&scope.purposes))?,
        ))
    }

    /// [`Self::verify_schedules`] after loading retained native history under
    /// current whole-book Read and Verify authority, as a reopened or
    /// checkpointed book needs for its asset schedules. Publishes nothing.
    pub fn verify_schedules_with_history(
        &mut self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::ScheduleVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_schedules_with_history(&purposes, capability)
        ))
    }

    /// Recompute every FX-valued entry recorded at or before `known_at` (the
    /// head when `None`) from the Rate documents it cites, under the law it
    /// names (plan §6.4, §15.3 `fa verify fx-conversion`; FA-INV-01 `base`).
    pub fn verify_fx_conversions(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::FxConversionVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_fx_conversions(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Verify FX laws against complete native history after reopening a book.
    /// Current whole-book Read and Verify authority admit loading and replay;
    /// the selected prefix is retained and no journal commit is published.
    pub fn verify_fx_conversions_with_history(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::FxConversionVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_fx_conversions_with_history(&purposes, capability, known_at)
        ))
    }

    /// The entries that keep a report in the book's currency from being made:
    /// foreign money without its value, at `known_at` (the head when `None`).
    /// The posting kernel records none any more (FA-REF-222); an older book or
    /// an imported opening balance may hold some.
    pub fn unvalued_foreign_entries(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::UnvaluedForeignEntries> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.unvalued_foreign_entries(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Compare period projections with retained birth declarations and
    /// transitions (plan §7.3, FA-INV-02). Complete journal integrity additionally
    /// requires [`Self::verify_periods_with_history`]; this projection check alone
    /// cannot discover a year whose control and all period vertices were retired.
    pub fn verify_periods(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::PeriodVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(self.verify_periods_internal(&scope.purposes, Some(seq))?))
    }

    pub(crate) fn verify_periods_internal(
        &self,
        purposes: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::PeriodVerification, BookError> {
        with_store!(&self.store, core => core.verify_periods(purposes, known_at))
    }

    /// Verify complete native Entry history and period projections at one
    /// captured prefix under current whole-book Read and Verify authority.
    /// Loads retained history after checkpoint reopen without publishing.
    pub fn verify_periods_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::PeriodHistoryVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_periods_with_history(&purposes, principal, capability, known_at)
        ))
    }

    /// Verify complete native Entry history and judge the approvals recorded
    /// with every posting and book control again (plan §14.3, FA-INV-10), under
    /// the authority [`Self::verify_periods_with_history`] asks for. That call
    /// judges the approvals of the period transitions.
    pub fn verify_entry_approvals_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::EntryApprovalsHistoryVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_entry_approvals_with_history(&purposes, principal, capability, known_at)
        ))
    }

    /// Explain an account's register cells in one period (`fa explain
    /// balance`, Doctrine 8): the cells, the fold they belong to, every
    /// contributing leg with its recorded sequence, and the cells' known-at
    /// history. `None` selects the current head; the result records the
    /// resolved sequence.
    pub fn explain_balance(
        &self,
        capability: &fa_policy::Capability,
        account: VId,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<BalanceExplanation> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.explain_balance(account, period_code, known_at)
    }

    /// Rank the entries visible at `known_at` (the head when `None`) whose
    /// description or memos match `query`, with the caller's `documents`
    /// records in the same index (`fa search`; see [`crate::search`],
    /// Doctrine 8): an index rebuilt from the journal for this query and never
    /// stored.
    pub fn search(
        &self,
        capability: &fa_policy::Capability,
        query: &str,
        known_at: Option<CommitSeq>,
        documents: &[crate::SearchIndexableRecord],
        kind: Option<crate::SearchRecordKind>,
    ) -> Outcome<crate::SearchResults> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.search(&scope.purposes, query, Some(seq), documents, kind))?,
        ))
    }

    /// Rebuild the search index at `known_at` (the head when `None`) over
    /// every visible entry and the caller's `documents_and_findings`, and
    /// verify its corpus hash and manifest digest (`fa verify search`; see
    /// [`crate::search`], Doctrine 8).
    pub fn verify_search(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
        documents_and_findings: &[crate::SearchIndexableRecord],
    ) -> Outcome<crate::SearchVerification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_search(&scope.purposes, Some(seq), documents_and_findings))?,
        ))
    }

    /// `selection` at `from` and at `to` (the head when `None`), what
    /// changed between them, and every entry recorded after `from` through
    /// `to` (`fa diff`; see [`crate::ledger_diff`]).
    pub fn ledger_diff(
        &self,
        capability: &fa_policy::Capability,
        selection: &crate::TrialBalanceSelection,
        from: CommitSeq,
        to: Option<CommitSeq>,
    ) -> Outcome<crate::LedgerDiff> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.ledger_diff(&scope.purposes, selection, from, to))?,
        ))
    }

    /// Run a compiled profile query at `known_at` (`fa query`; see
    /// [`crate::query`], Doctrine 8): native execution over one recorded
    /// prefix under current whole-book read authority. A bounded open-amount
    /// pipeline combines its source read and historical fold with a native
    /// continuation; `certify_query` binds both stages in v2. With `period`,
    /// the period must exist there.
    pub fn query_native(
        &self,
        capability: &fa_policy::Capability,
        native: &crate::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> Outcome<crate::QueryRows> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.query_native(native, known_at, period)
    }

    /// Run a native profile query at an explicitly selected sequence under
    /// current authority. Known-at ceilings are enforced before any graph
    /// read; other scoped graph caveats remain unsupported and refuse.
    pub fn query_native_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        native: &crate::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> Outcome<crate::QueryRows> {
        with_store!(&self.store, core => core.query_native_for(
            &self.purposes(), principal, capability, native, known_at, period
        ))
    }

    /// Run a profile statement and certify exactly its result (`fa query
    /// --certify`); see [`crate::QueryCertificate`].
    pub fn certify_query(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        statement: &str,
    ) -> Outcome<crate::CertifiedQuery> {
        with_store!(&self.store, core => core.certify_query(
            &self.purposes(), principal, capability, statement
        ))
    }

    /// Replay a query certificate under current read authority.
    pub fn replay_query(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::QueryCertificate,
    ) -> Outcome<crate::QueryRows> {
        with_store!(&self.store, core => core.replay_query(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a query certificate, then run its statement at the head.
    pub fn query_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::QueryCertificate,
    ) -> Outcome<crate::QueryCertificateStatus> {
        with_store!(&self.store, core => core.query_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Run a registered Lantern procedure over the trunk as known at
    /// `known_at` (the head when `None`) and, for the historical folds,
    /// through `effective_through`: a pure read (plan §11, Doctrine 8),
    /// refused at the first charge past `budget` (fa-1tvm).
    pub fn run_procedure(
        &self,
        capability: &fa_policy::Capability,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let scope = match self.read_scope_in(&self.root, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => core.run_procedure(
            &scope.purposes,
            procedure,
            Some(seq),
            effective_through,
            budget,
        ))?))
    }

    /// Keep the supporting calculation, including funded maturity schedules
    /// (Doctrine 8 capability-admitted before observing book state).
    pub fn run_procedure_detailed(
        &self,
        capability: &fa_policy::Capability,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
    ) -> Outcome<(fa_lantern::ProcedureRun, fa_lantern::ProcedureDetail)> {
        let scope = match self.read_scope_in(&self.root, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.run_procedure_detailed(
                &scope.purposes,
                procedure,
                Some(seq),
                effective_through,
                budget,
            ))?,
        ))
    }

    /// [`Self::run_procedure`], and how many planted test schemes the
    /// procedure finds in the same snapshot (`fa-r8zg.42`). A pure read: the
    /// schemes exist in memory only.
    pub fn run_procedure_with_power(
        &self,
        capability: &fa_policy::Capability,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
        power: fa_lantern::PowerRequest,
    ) -> Outcome<(fa_lantern::ProcedureRun, fa_lantern::SeededPowerReport)> {
        let scope = match self.read_scope_in(&self.root, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.run_procedure_with_power(
                &scope.purposes,
                procedure,
                Some(seq),
                effective_through,
                budget,
                power,
            ))?,
        ))
    }

    /// Run a registered Lantern procedure while citing a retained
    /// split-conformal [`fa_lantern::RetainedThresholdCard`] (`fa-r8zg.20`,
    /// Doctrine 8 capability-admitted before observing book state).
    pub fn run_procedure_with_threshold_card(
        &self,
        capability: &fa_policy::Capability,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
        threshold_card: &fa_lantern::RetainedThresholdCard,
    ) -> Outcome<(fa_lantern::ProcedureRun, fa_lantern::ProcedureDetail)> {
        let scope = match self.read_scope_in(&self.root, capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.run_procedure_with_threshold_card(
                &scope.purposes,
                procedure,
                Some(seq),
                effective_through,
                budget,
                threshold_card,
            ))?,
        ))
    }

    /// Load and validate a retained split-conformal
    /// [`fa_lantern::RetainedThresholdCard`] stored as a book document at or
    /// before `known_at` (`fa-r8zg.20`, Doctrine 8).
    pub fn read_threshold_card_document(
        &mut self,
        capability: &fa_policy::Capability,
        oid: &fa_model::Oid,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(u8, fa_lantern::RetainedThresholdCard)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.read_threshold_card_document(&purposes, capability, oid, known_at)
        ))
    }

    /// Compare a retained filing with statement certificates of this book
    /// (plan §12.1 `tieout.filing`; [`crate::AsyncBook::tie_out_filing`]).
    pub fn tie_out_filing(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::filing_tieout::FilingTieOutRequest,
    ) -> Outcome<crate::filing_tieout::FilingTieOut> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.tie_out_filing(&purposes, capability, request)
        ))
    }

    /// Incrementally advance a derived bitemporal Z-set projection index via
    /// `delta_since` (`fa-r8zg.8`, `FA-INV-04`, Doctrine #8 capability-checked).
    pub fn advance_projection_index(
        &self,
        capability: &fa_policy::Capability,
        index: &mut fa_registers::BitemporalProjectionIndex,
        target: Option<CommitSeq>,
    ) -> Outcome<fa_registers::ProjectionWork> {
        with_store!(&self.store, core => core.advance_projection_index(
            &self.purposes(),
            capability,
            index,
            target,
        ))
    }

    /// Rebuild a derived bitemporal Z-set projection index deterministically
    /// from the immutable journal through `known_at` (`FA-INV-04`, `fa-r8zg.8`).
    pub fn rebuild_projection_index(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::BitemporalProjectionIndex> {
        with_store!(&self.store, core => core.rebuild_projection_index(
            &self.purposes(),
            capability,
            known_at,
        ))
    }

    /// Query active valid-time relationship edges (`CONTROLS`, `OWNS`,
    /// `RELATED_TO`) from a derived Z-set projection index in `O(log N + |tail|)`.
    pub fn query_projection_controls(
        index: &fa_registers::BitemporalProjectionIndex,
        branch_id: fa_model::Id128,
        known_at: CommitSeq,
        effective_day: DateDay,
    ) -> Result<
        (
            Vec<fa_registers::IndexedRelationship>,
            fa_registers::ProjectionWork,
        ),
        BookError,
    > {
        Ok(fa_lantern::projection::query_active_controls(
            index,
            branch_id,
            known_at,
            effective_day,
        )?)
    }

    /// Prove bit-for-bit equivalence between the derived Z-set projection index,
    /// a fresh journal rebuild, and an unindexed `Snapshot::read` refold.
    pub fn verify_projection_index(
        &self,
        capability: &fa_policy::Capability,
        index: &fa_registers::BitemporalProjectionIndex,
        known_at: Option<CommitSeq>,
        effective_from: Option<DateDay>,
        effective_through: Option<DateDay>,
    ) -> Outcome<fa_registers::ProjectionSlice> {
        with_store!(&self.store, core => core.verify_projection_index(
            &self.purposes(),
            capability,
            index,
            known_at,
            effective_from,
            effective_through,
        ))
    }

    /// Build a deterministic flow-of-funds exhibit over the money-flow projection
    /// anchored at `account` and `source` (`fa-cet`, `fa-949`, Doctrine 8).
    pub fn flow_of_funds_exhibit(
        &self,
        capability: &fa_policy::Capability,
        account: VId,
        source: VId,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
    ) -> Outcome<fa_statements::render::FlowOfFundsExhibit> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.flow_of_funds_exhibit(&scope.purposes, account, source, Some(seq), effective_through))?,
        ))
    }

    /// Admit explicit current procedure scope before loading its native history.
    pub fn prepare_procedure_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        procedure: &str,
        produce: bool,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_procedure_history(
            &purposes, principal, capability, procedure, produce
        )))
    }

    /// Discover a retained procedure's identity under Read and admit its
    /// additional scope before hydrating the native inputs needed for replay.
    pub fn prepare_retained_procedure_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_retained_procedure_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Execute with current Read and procedure-specific authority, hydrating
    /// retained native history as needed. Does not require Produce or publish.
    pub fn run_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.run_procedure_with_history(
            &purposes, principal, capability, request
        )))
    }

    /// Like [`Self::run_procedure_with_history`], optionally citing a retained
    /// split-conformal [`fa_lantern::RetainedThresholdCard`] (`fa-r8zg.20`).
    pub fn run_procedure_with_history_and_threshold_card(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
        threshold_card: Option<&fa_lantern::RetainedThresholdCard>,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.run_procedure_with_history_and_threshold_card(
                &purposes, principal, capability, request, threshold_card
            )
        ))
    }

    /// Certify a registered procedure under current read and produce authority.
    /// The complete source closure is retained only when explicitly published.
    pub fn certify_procedure(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<crate::CertifiedProcedure> {
        with_store!(&self.store, core => core.certify_procedure(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a procedure from a cold book after Read, Produce and any bank
    /// Reconcile scope are all admitted. Retains no artifact until requested.
    pub fn certify_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
    ) -> Outcome<crate::CertifiedProcedure> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_procedure_with_history(
            &purposes, principal, capability, request
        )))
    }

    /// Like [`Self::certify_procedure_with_history`], optionally binding a
    /// retained split-conformal [`fa_lantern::RetainedThresholdCard`] in
    /// `fa:procedure-output:v2` (`fa-r8zg.20` item 5).
    pub fn certify_procedure_with_history_and_threshold_card(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ProcedureRequest,
        threshold_card: Option<(u8, &fa_lantern::RetainedThresholdCard)>,
    ) -> Outcome<crate::CertifiedProcedure> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.certify_procedure_with_history_and_threshold_card(
                &purposes, principal, capability, request, threshold_card
            )
        ))
    }

    /// Replay an original procedure after admitted native history hydration.
    pub fn replay_procedure_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<fa_lantern::ProcedureRun> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_procedure_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Replay an analytic certificate, then compare its exact procedure and
    /// original question at the current head, under current read authority.
    pub fn procedure_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<crate::ProcedureCertificateStatus> {
        with_store!(&self.store, core => core.procedure_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Admit current authority before loading native history and comparing a
    /// saved analytic result with the same procedure's present result.
    pub fn procedure_certificate_status_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<crate::ProcedureCertificateStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.procedure_certificate_status_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Publish every occurrence in a retained procedure run atomically.
    /// Retrying its certificate returns the original publication and identities.
    pub fn record_findings(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_findings(
            &purposes, principal, capability, certificate
        )))
    }

    /// Replay the complete original observations in one recorded run.
    pub fn read_findings(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.read_findings(
            &purposes, principal, capability, certificate
        )))
    }

    /// Read and replay a recorded run from a cold book with admitted history.
    pub fn read_findings_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.read_findings_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Resolve an immutable finding with the retained run's admitted history.
    pub fn finding_by_vid_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
    ) -> Outcome<crate::findings::RecordedFinding> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_by_vid_with_history(
            &purposes, principal, capability, finding
        )))
    }

    /// Discover recorded procedure runs at one fixed publication frontier.
    /// Native manifests are checked through HEAD and each returned run is
    /// replayed before any page is returned. This does not publish a journal entry.
    pub fn finding_runs(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::findings::lookup::FindingRunPageRequest,
    ) -> Outcome<crate::findings::lookup::FindingRunPage> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_runs(
            &purposes, principal, capability, request
        )))
    }

    /// Resolve one immutable finding after replaying its certified source run.
    pub fn finding_by_vid(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
    ) -> Outcome<crate::findings::RecordedFinding> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.finding_by_vid(
            &purposes, principal, capability, finding
        )))
    }

    /// Verify a finding's complete decision chain before selecting a cutoff.
    /// History hydration may update the substrate's disposable read state.
    pub fn finding_review_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        finding: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_review_history(
            &purposes, principal, capability, finding, known_at
        )))
    }

    /// Read all observations and their verified human decisions at one cutoff.
    /// This is the inventory of one certified run, including unreviewed findings.
    pub fn finding_run_review_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_run_review_history(
            &purposes, principal, capability, certificate, known_at
        )))
    }

    /// Append an independently authorized human review without changing a finding.
    pub fn review_finding(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::findings::review::FindingReviewRequest,
    ) -> Outcome<crate::findings::review::FindingReview> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.review_finding(
            &purposes, principal, capability, request
        )))
    }

    /// Review an explicit selection from one retained finding run in ONE
    /// native transaction: any refused request refuses the whole set.
    pub fn review_finding_run(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        requests: &[crate::findings::review::FindingReviewRequest],
    ) -> Outcome<Vec<crate::findings::review::FindingReview>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.review_finding_run(
            &purposes, principal, capability, certificate, requests
        )))
    }

    /// Produce the original numbered workpaper from a replayed recorded run.
    pub fn finding_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::FindingWorkpaper> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.finding_workpaper(
            &purposes, principal, capability, certificate
        )))
    }

    /// Produce a verified source workpaper after admitted native hydration.
    pub fn finding_workpaper_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
    ) -> Outcome<crate::findings::FindingWorkpaper> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_workpaper_with_history(
            &purposes, principal, capability, certificate
        )))
    }

    /// Recompute a saved finding workpaper from a cold book's native history.
    pub fn replay_finding_workpaper_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_workpaper_with_history(
            &purposes, principal, capability, bytes
        )))
    }

    /// Produce an unchanged source workpaper and its separate review appendix.
    pub fn finding_review_workpaper(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &[u8; 32],
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::findings::review::FindingReviewWorkpaper> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.finding_review_workpaper(
            &purposes, principal, capability, certificate, known_at
        )))
    }

    /// Verify a complete original workpaper against retained native history.
    pub fn replay_finding_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::RecordedFindings> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.replay_finding_workpaper(
            &purposes, principal, capability, bytes
        )))
    }

    /// Verify both original observations and a fixed-cutoff human review appendix.
    pub fn replay_finding_review_workpaper(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_review_workpaper(
            &purposes, principal, capability, bytes
        )))
    }

    /// Verify that a delivered review workpaper answers an independent source
    /// and exact review cutoff, then replay every observation and decision.
    pub fn replay_finding_review_workpaper_for(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected: &crate::findings::review::workpaper::FindingReviewExpectation,
    ) -> Outcome<crate::findings::review::FindingRunReviewHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_finding_review_workpaper_for(
            &purposes, principal, capability, bytes, expected
        )))
    }

    /// Stock balances from inception through the latest selected period's end.
    pub fn trial_balance(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<TrialBalance> {
        self.trial_balance_at(capability, periods, None)
    }

    /// Stock balances through the latest selected period, at a recorded frontier.
    /// `None` selects the current head; the result records the resolved sequence.
    pub fn trial_balance_at(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = crate::ReportSelection::TrialBalance(
            crate::TrialBalanceSelection::Periods(periods.to_vec()),
        );
        let seq = match scope.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.trial_balance_at(&scope.purposes, periods, Some(seq)))?,
        ))
    }

    pub(crate) fn trial_balance_at_internal(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        with_store!(&self.store, core => core.trial_balance_at(&self.purposes(), periods, known_at))
    }

    /// Load the delta window back to the oldest maintained register cursor
    /// so head reads in this process can fold just the tail after each
    /// cursor (fa-715; see [`AsyncBook::prepare_head_reads`]).
    pub fn prepare_head_reads(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_head_reads(
            &purposes, principal, capability,
        )))
    }

    /// Load the head delta window for a civil cutoff that can be answered
    /// with complete periods. Uses the same authority as other head reads.
    pub fn prepare_as_of_head_read(
        &mut self,
        principal: VId,
        capability: &fa_journal::Capability,
        day: DateDay,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_head_reads_through(
            &purposes, principal, capability, Some(day),
        )))
    }

    /// The trial balance at the head and how it was served: maintained
    /// cells plus the exact tail, or the literal fold and why (plan §17).
    pub fn trial_balance_served(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.trial_balance_served(periods)
    }

    /// The period activity at the head and how it was served (plan §17).
    pub fn period_activity_served(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.period_activity_served(periods)
    }

    /// Stock balances through an inclusive civil date, including opening history.
    /// Complete periods use checked maintained cells and their exact tails when
    /// available; other cutoffs retain the literal journal fold.
    pub fn balance_as_of(
        &self,
        capability: &fa_policy::Capability,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.balance_as_of(day, known_at)
    }

    /// Literal movements in the selected periods, with each period counted once.
    /// This does not apply income-statement class exclusions.
    pub fn period_activity(
        &self,
        capability: &fa_policy::Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = crate::TrialBalanceSelection::Activity(periods.to_vec()).into();
        let seq = match scope.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.period_activity(&scope.purposes, periods, Some(seq)))?,
        ))
    }

    pub(crate) fn period_activity_internal(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        with_store!(&self.store, core => core.period_activity(&self.purposes(), periods, known_at))
    }

    /// Load a report's retained native history when its symbols or selected
    /// prefix require it. Current whole-book Read admission precedes loading;
    /// report evaluation verifies the selected context afterward. This never
    /// publishes a journal commit or repairs a changed registry mirror.
    pub fn prepare_report_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_report_history(&purposes, principal, capability, known_at)
        ))
    }
}
