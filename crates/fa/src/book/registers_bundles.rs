//! Register maintenance/verification, accumulator checkpoints/proofs, external feed reconciliation, and evidence bundle production facade methods on [`Book`].

use asupersync::Cx;
use fa_registers::{Fold, Verification};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, BundleExtras, Outcome, ProducedBundle, Store};

impl Book {
    /// Materialize a period's registers from a fresh fold.
    pub fn materialize_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<(Fold, CommitSeq)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.materialize_registers(&purposes, principal, capability, period_code)))
    }

    /// [`Book::materialize_registers`] for each period, in order, reading
    /// the book once for all of them where that is exact; the results stop
    /// after the first error, as a loop over the periods stops.
    pub fn materialize_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<(Fold, CommitSeq), BookError>>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.materialize_registers_each(&purposes, principal, capability, period_codes)))
    }

    /// Refold a period and compare it to its stored registers (`fa verify
    /// registers`, Doctrine 8).
    pub fn verify_registers(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<Verification> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.verify_registers(period_code)
    }

    /// [`Book::verify_registers`] for each period, in order, reading the
    /// book once for all of them; the results stop after the first error,
    /// as a loop over the periods stops (Doctrine 8). Loading the commits
    /// that show one read to be enough publishes nothing, and what cannot be
    /// loaded is read from the journal instead.
    pub fn verify_registers_each(
        &mut self,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<Verification, BookError>>> {
        if let Err(refusal) = self.admit_whole_book_read(&self.root, capability)? {
            return Ok(Err(refusal));
        }
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.load_register_history(&purposes, period_codes)
        ))?;
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_registers_each(&scope.purposes, period_codes))?,
        ))
    }

    /// Prove one period's per-legal-entity register against the journal
    /// at the head (FA-INV-01 `per-entity`; see
    /// [`fa_registers::verify_entities`], Doctrine 8).
    pub fn verify_entities(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::EntityVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_entities(&scope.purposes, period_code))?,
        ))
    }

    /// [`Book::verify_entities`] for each period, in order, reading the
    /// journal once for all of them; the results stop after the first
    /// error, as a loop over the periods stops (Doctrine 8).
    pub fn verify_entities_each(
        &self,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<fa_registers::EntityVerification, BookError>>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_entities_each(&scope.purposes, period_codes))?,
        ))
    }

    /// Incrementally maintain native posted/pending period registers from
    /// committed Entry payloads. Cells and the consumed cursor publish in
    /// one commit. A retired delta cursor rebuilds from the journal; detected
    /// cache drift is an error requiring an explicit rebuild.
    pub fn advance_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_registers(&purposes, principal, capability, period_code)))
    }

    /// Maintain exact functional-currency period activity, separated by legal
    /// entity, under the same authority as native register maintenance. This
    /// projection is optional; certified reports retain independent replay.
    pub fn advance_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.advance_functional_registers(
            &purposes, principal, capability, period_code
        )))
    }

    /// Explicitly rebuild the optional functional activity projection from
    /// the authoritative journal. No accounting entry is changed.
    pub fn rebuild_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_functional_registers(
            &purposes, principal, capability, period_code
        )))
    }

    /// Independently refold the prefix claimed by a functional snapshot. An
    /// absent cache makes no verification claim; this never repairs one.
    pub fn verify_functional_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::functional_maintainer::Verification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_functional_registers(
            &purposes, principal, capability, period_code, known_at
        )))
    }

    /// Independently verify selected functional snapshots at one observation,
    /// sharing Entry currentness reads without publishing or repairing caches.
    pub fn verify_functional_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_registers::functional_maintainer::Verification>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_functional_registers_each(
            &purposes, principal, capability, periods, known_at
        )))
    }

    /// [`Book::advance_registers`] under the caller's serving context. Timed
    /// maintenance awaits the existing native publication without starting a
    /// nested runtime or replacing the serving region's cancellation/budget.
    pub async fn advance_registers_with(
        &mut self,
        cx: &Cx,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_registers(
            &purposes, principal, capability, period_code
        ).await)
    }

    /// [`Book::advance_functional_registers`] under the caller's serving
    /// context, preserving its cancellation and budget without a nested runtime.
    pub async fn advance_functional_registers_with(
        &mut self,
        cx: &Cx,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        let purposes = PurposeContexts::narrow_runtime_root(cx);
        with_store!(&mut self.store, core => core.advance_functional_registers(
            &purposes, principal, capability, period_code
        ).await)
    }

    /// Replace native posted/pending period registers and their maintenance
    /// cursor by a fresh journal fold, atomically. Authoritative objects are
    /// never changed. Reports continue to use their independent literal fold.
    pub fn rebuild_registers(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_code: &str,
    ) -> Outcome<fa_registers::Advance> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_registers(&purposes, principal, capability, period_code)))
    }

    /// [`Book::rebuild_registers`] for each period, in order, reading the
    /// book once for all of them where that is exact; the results stop after
    /// the first error, as a loop over the periods stops.
    pub fn rebuild_registers_each(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period_codes: &[&str],
    ) -> Outcome<Vec<Result<fa_registers::Advance, BookError>>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rebuild_registers_each(&purposes, principal, capability, period_codes)))
    }

    /// The public key this book's transparency checkpoints are signed with
    /// (Ed25519, plan §13.2). An outsider is given it out of band and
    /// passes it to `fa_verify::verify_checkpoint`.
    #[must_use]
    pub fn checkpoint_public_key(&self) -> [u8; 32] {
        with_store!(&self.store, core => core.checkpoint_public_key())
    }

    /// Publish an accumulator state for this book's entry prefix and the
    /// transparency checkpoint beside it, signed with the book's key.
    /// `witness` authorizes publication, not changing its recomputed contents.
    /// Admission precedes storage observation; Agent profiles cannot publish
    /// on trunk. Expiry is checked at the single-writer admission frontier.
    pub fn checkpoint(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::Checkpointed> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.checkpoint(&purposes, principal, capability)))
    }

    /// Recompute every accumulator state from its journal prefix, and every
    /// checkpoint from the same prefix and the book's key under current
    /// whole-book `Read` authority. The result verifies entry prefixes and the
    /// book's own checkpoint signatures, not witnesses or document-receipt claims.
    pub fn verify_accumulator(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_accumulator(&scope.purposes))?,
        ))
    }

    /// Verify the accumulator after loading only the retained delta interval
    /// needed to share a journal observation across its checkpoints. Current
    /// whole-book Read and Verify authority admit that loading. No journal
    /// commit is published; unavailable history retains literal verification.
    pub fn verify_accumulator_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_accumulator_with_history(&purposes, principal, capability)
        ))
    }

    /// Every journaled accumulator state, newest first, following each
    /// state's `prev_state_oid` (plan §13.2; `fa checkpoint list`). This
    /// reads the chain as recorded and recomputes nothing: a link it cannot
    /// follow is an error here, and [`Book::verify_accumulator`] is the
    /// check that recomputes each state from the journal.
    pub fn checkpoints(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_notary::StoredState>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.checkpoints(&scope.purposes))?,
        ))
    }

    /// Export a raw Notary proof or 80-byte checkpoint for the independent
    /// `fa-verify` program. The holder must have current read and produce
    /// authority for this book. The selected checkpoint is recomputed from
    /// retained journal history; no new checkpoint or other write occurs.
    /// Outsiders establish trust in the unsigned checkpoint separately.
    pub fn export_proof(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::ProofRequest,
    ) -> Outcome<crate::ProofArtifact> {
        with_store!(&self.store, core => core.export_proof(&self.purposes(), principal, capability, request))
    }

    /// The sorted, distinct account/unit cells of every migration chunk at
    /// `state` through `effective_through`, optionally restricted to legs on
    /// `account`. Open and abandoned runs remain candidates: the resulting
    /// balance proofs decide their visibility, not the extract's row filter.
    /// This observes and authenticates the whole checkpoint prefix, so it
    /// requires current whole-book read and produce authority even for one
    /// account. No write occurs, and the requests are bounded by the bundle
    /// balance limit. Pass them to [`Book::produce_bundle`] at the same state;
    /// these requests alone are not a proof of any chunk's visibility.
    pub fn migration_balance_requests(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: fa_model::Oid,
        account: Option<VId>,
        effective_through: DateDay,
    ) -> Outcome<Vec<fa_notary::BalanceRequest>> {
        with_store!(&self.store, core => core.migration_balance_requests(
            &self.purposes(), principal, capability, state, account, effective_through
        ))
    }

    /// Export the complete record-bearing suffix from the recorded state
    /// the recipient retained to a later one (default: the latest), under
    /// current read and produce authority, as [`crate::SuffixArtifact`]:
    /// every appended record is disclosed, controls and evidence records
    /// included. Export never mutates the book.
    pub fn export_suffix(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::SuffixRequest,
    ) -> Outcome<crate::SuffixArtifact> {
        with_store!(&self.store, core => core.export_suffix(&self.purposes(), principal, capability, request))
    }

    /// Cosign the recorded state `state` (default: the latest) with a
    /// witness's key (plan §13.5, fa-qtfd): the state's signed checkpoint
    /// with the witness's signature added, an attestation that this root was
    /// observed, never a statement about the ledger's content. The holder
    /// needs current read and witness authority. Given `previous`, the
    /// cosigned checkpoint this witness key produced last, the book must
    /// prove that this state extends it (an outsider re-checks that with
    /// `fa-verify consistency`); a rollback or rewritten history is refused
    /// (`NOT_EXTENDED`) and nothing is signed. With `onto`, the signature is
    /// added to that already-cosigned checkpoint of the same state. Nothing
    /// is written to the book.
    pub fn witness_checkpoint(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        witness: &fa_notary::SigningKey,
        request: crate::WitnessRequest<'_>,
    ) -> Outcome<crate::Witnessed> {
        with_store!(&self.store, core => core.witness_checkpoint(
            &self.purposes(), principal, capability, witness, request,
        ))
    }

    /// Load immutable source/review birth prefixes needed even by a HEAD
    /// external-feed report after a persisted book is reopened at a checkpoint.
    pub fn prepare_external_feed_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_feed_history(
            &purposes, principal, capability, known_at,
        )))
    }

    /// Reconcile every reviewed batch of a named external feed against all
    /// activity on its selected control account, retaining unmatched leg refs.
    pub fn reconcile_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::ExternalFeedReconciliation> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.reconcile_external_feed(
            &purposes, principal, capability, request,
        ))
    }

    /// Bind a whole-feed reconciliation to its fixed historical source and
    /// independently selected control account and effective cutoff.
    pub fn certify_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::CertifiedExternalFeed> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.certify_external_feed(
            &purposes, principal, capability, request,
        ))
    }

    pub fn replay_external_feed(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<crate::ExternalFeedReconciliation> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.replay_external_feed(
            &purposes, principal, capability, certificate, expected,
        ))
    }

    /// Recompute a certificate's selected scope at its original prefix and
    /// HEAD, attributing changes to later journal publications.
    pub fn external_feed_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ExternalFeedCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.external_feed_certificate_status(
            &purposes, principal, capability, certificate,
        ))
    }

    /// Produce a portable native or dimension-filtered trial balance, statement
    /// open-item report or balance explanation for `fa-verify report`.
    /// Replays the certificate under current whole-book read/produce authority,
    /// then exports every payload in a signed checkpoint covering its prefix.
    /// Returns `None` if the selected recorded checkpoint is unavailable.
    /// Native statements carry authenticated registry inputs when the exact
    /// closure is available. Legacy bundles retain recipient-supplied unit
    /// premises and require the complete unit-ID list for verification.
    /// Open-item reports and balance explanations require the exact authenticated
    /// registry closure; they never fall back to an unbound accounting premise.
    /// Explanations additionally require their original retained reason-code
    /// epoch. Historical key-derived replacement identities in the selected
    /// prefix remain unsupported by the portable explanation interpreter.
    pub fn produce_report_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_report_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    pub(crate) fn scenario_dimension_history_at(
        &self,
        fork_at: CommitSeq,
        selected_plans: &[fa_journal::PlannedIntent],
    ) -> Outcome<fa_notary::scenario::ScenarioDimensionHistory> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.scenario_dimension_history_at(
            &purposes, fork_at, selected_plans,
        ))
    }

    pub(crate) fn scenario_valuation_closure(
        &self,
        trunk: &crate::ReportCertificate,
    ) -> Outcome<crate::scenario::portable::ValuationClosure> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.scenario_valuation_closure(&purposes, trunk))
    }

    pub(crate) fn finish_scenario_math_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::portable::PreparedScenarioMath,
    ) -> Outcome<ProducedBundle> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.finish_scenario_math_bundle(
            &purposes, principal, capability, prepared,
        ))
    }

    pub(crate) fn scenario_package_basis(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
    ) -> Outcome<Option<(fa_notary::Journal, fa_notary::StoredCheckpoint)>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.scenario_package_basis(
            &purposes, principal, capability, state,
        ))
    }

    pub(crate) fn finish_scenario_package(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::package::PreparedScenarioPackage,
    ) -> Outcome<ProducedBundle> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.finish_scenario_package(
            &purposes, principal, capability, prepared,
        ))
    }

    /// Export a summary trial balance for independent offline replay. The
    /// complete signed prefix and original registry closure authenticate its
    /// historical chart, leaf drilldown, selected roots and uncovered coverage.
    /// Requires current whole-book read/produce authority and returns `None`
    /// when the requested checkpoint is unavailable. Recipient pins bind the
    /// outer summary certificate, including its exact root selection.
    pub fn produce_summary_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_summary_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export a native or functional statement comparison for independent offline replay.
    /// Both historical statements, exact deltas and zero-balance chart mapping
    /// changes are bound by the original outer certificate. A complete signed
    /// prefix and shared original registry closure supply both source frontiers.
    /// Functional comparisons additionally carry the historical Book parameters
    /// and exact Rate evidence, independently selected and checked at each frontier.
    /// Requires current whole-book read/produce authority, appends nothing, and
    /// returns `None` when the requested checkpoint is unavailable. Cross-registry
    /// comparisons remain supported only by in-book replay.
    pub fn produce_statement_diff_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_statement_diff_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export every native statement publication for independent offline replay.
    /// One authenticated complete prefix and shared registry closure prove all
    /// intermediate sources, including zero-effect publications and entry links.
    /// Migration publications and legacy-ambiguous replacement identities remain
    /// explicit refusals; retained in-book replay supports their complete trace.
    pub fn produce_statement_trace_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_statement_trace_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable effective-date aging schedule for `fa-verify report`.
    /// Replays both the source OpenItems certificate and the historical cutoff
    /// under current whole-book read/produce authority. The complete signed
    /// prefix and exact registry closure allow a recipient to reconstruct the
    /// items, applications, age bands and separate debit/credit totals without
    /// the source book. The receipt binds the outer aging certificate.
    ///
    /// Ages are measured from posting effective dates, not contractual due
    /// dates. Sequence-selected trunk certificates are supported. Returns
    /// `None` if the selected recorded checkpoint is unavailable.
    pub fn produce_aging_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_aging_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable lot schedule with a complete signed native prefix.
    /// Offline verification requires the recipient's independently expected
    /// base unit as well as the original account, prefix and cutoff. The bundle
    /// proves acquisitions, relief provenance and remaining quantities/costs;
    /// it makes no FIFO/LIFO, tax-treatment or disposal-admission claim.
    pub fn produce_lots_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_lots_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a signed complete-prefix bundle for independent reproduction of
    /// jet.round_amounts v1. The outer procedure certificate binds its exact
    /// parameters, findings, work and decision card; the original native,
    /// procedure and SoD registries accompany it. Current whole-book read and
    /// produce authority are required. Effective cutoffs, input handles and
    /// other procedure profiles are explicitly unsupported by this version.
    /// Returns `None` when the requested checkpoint is unavailable.
    pub fn produce_procedure_report_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_procedure_report_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable contractual-maturity aging report. The complete
    /// signed prefix retains original terms and application history so an
    /// independent verifier can reconstruct scheduled and unscheduled amounts.
    pub fn produce_due_date_aging_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_due_date_aging_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable account lead schedule for `fa-verify report`.
    /// Replays the complete roll-forward at its historical recorded prefix
    /// under current whole-book read/produce authority. The signed complete
    /// prefix and exact four-registry closure let a recipient reconstruct
    /// opening balances, every posted movement and closing balances; even
    /// offsetting movements remain independently checkable. The outer
    /// roll-forward certificate is preserved and bound by the signed receipt.
    /// Sequence-selected trunk certificates are supported. Returns `None`
    /// when the selected recorded checkpoint is unavailable.
    pub fn produce_roll_forward_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_roll_forward_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce classified direct cash flow for independent `fa-verify report`
    /// recomputation. The bundle carries every original selected cash movement
    /// and the exact four-document historical registry closure. Current
    /// whole-book read/produce authority is checked before observing history;
    /// the receipt binds the outer classification certificate, not merely its
    /// roll-forward source. Returns `None` when its checkpoint is unavailable.
    pub fn produce_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::CashFlowCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_cash_flow_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Produce a portable Statement of Changes in Equity. The complete signed
    /// journal and historical registry closure let an outsider recompute the
    /// entire equity/income chart, owner movements and closing-transfer identity.
    /// Current whole-book read/produce authority precedes history observation;
    /// the receipt binds the original outer certificate and its role choices.
    pub fn produce_equity_roll_forward_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_equity_roll_forward_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export both original equity sources and their exact comparison against
    /// the caller's independently retained fixed question.
    pub fn produce_equity_roll_forward_diff_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_equity_roll_forward_diff_bundle(
            &purposes, principal, capability, state, certificate, expected,
        )))
    }

    /// Produce policy-classified direct cash flow for offline recomputation.
    /// Native replay derives each classification from complete original
    /// counterpart entries; the signed outer artifact preserves every policy
    /// rule, override and decision basis. Current whole-book read/produce
    /// authority and the exact historical registry closure are mandatory.
    /// Policy choices are retained inputs, not journaled approval or activation.
    /// Returns `None` when the selected checkpoint is unavailable.
    pub fn produce_cash_flow_policy_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_policy::CashFlowPolicyCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_cash_flow_policy_bundle(
            &purposes, principal, capability, state, certificate,
        )))
    }

    /// Export exact original cash-leg partitions for independent verification.
    /// Current whole-book read and produce authority precede source access.
    /// The recipient independently selects the fixed native request and full
    /// definition, including portions and reasons; the original outer digest
    /// identifies that complete claim. Returns `None` for an absent checkpoint.
    pub fn produce_split_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_split_cash_flow_bundle(
            &purposes, principal, capability, state, certificate, expected, expected_definition,
        )))
    }

    /// Export an indirect earnings-to-cash workpaper for independent replay of
    /// its original income, non-cash legs and explicit, policy or split cash
    /// basis. The whole prefix is confidential and requires current whole-book
    /// read and produce authority. `expected` must be independently retained;
    /// the supplied artifact cannot choose its own question. Export appends
    /// nothing and returns `None` for an absent checkpoint.
    pub fn produce_indirect_cash_flow_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::IndirectCashFlowCertificate,
        expected: &crate::IndirectCashFlowRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_indirect_cash_flow_bundle(
            &purposes, principal, capability, state, certificate, expected,
        )))
    }

    /// Export an aging-to-control reconciliation under current whole-book
    /// read and produce authority. The original aging and AsOf trial-balance
    /// certificates share one signed, complete journal prefix and original
    /// registry closure. Recipients can recompute every open, posted, pending
    /// and difference cell without the source book.
    ///
    /// `expected` is the recipient's independently selected account, civil
    /// cutoff, fixed recorded sequence and age bands; HEAD is not an expectation.
    /// The outer reconciliation digest identifies the delivered claim. Export
    /// appends nothing and returns `None` when the selected checkpoint is absent.
    pub fn produce_aging_reconciliation_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_aging_reconciliation_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export historical portfolio coverage and per-account aging/control
    /// comparisons under current whole-book read and produce authority. The
    /// recipient's independently selected scope, cutoff, fixed recorded prefix
    /// and age bands must match before any complete source closure is exported.
    pub fn produce_aging_portfolio_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_aging_portfolio_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export contractual-aging reconciliation under current whole-book read
    /// and produce authority, bound to an independently fixed request.
    pub fn produce_due_date_aging_reconciliation_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_due_date_aging_reconciliation_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export an original native AR/AP reconciliation for independent replay.
    /// Current whole-book Read and Produce authority are required. `expected`
    /// supplies the recipient's exact code, control account, civil cutoff and
    /// fixed recorded prefix; the outer certificate and both registry closures
    /// remain unchanged. Returns `None` if the selected checkpoint is absent.
    pub fn produce_native_subledger_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_native_subledger_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Export reviewed external detail and the complete control-account fold
    /// at the original recorded prefix. `expected` must independently fix the
    /// feed, control account, civil cutoff and recorded sequence. Current Read
    /// and Produce authority is checked before observing source evidence.
    pub fn produce_external_feed_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.produce_external_feed_bundle(
                &purposes, principal, capability, state, certificate, expected,
            )
        ))
    }

    /// Produce an evidence bundle (plan §13.2) and its detached production
    /// receipt. The bundle is produced against the journaled state `state`
    /// (default: the latest), whose checkpoint is recomputed from the
    /// journal and the book's key first; it is a pure function of the
    /// request and that checkpoint, so producing it again gives the same
    /// bytes. The receipt records `principal`, the recorded sequence the
    /// production was admitted at and `capability`'s commitment, signed
    /// with the book's key. `produce` authorizes the production, and
    /// admission (current, not revoked) precedes every read of the journal.
    /// Each cited document is read as `capability` may see it
    /// ([`Book::read_document_for`], decided before any read of its bytes):
    /// a document it sees only as a redacted view gets a stub without bytes,
    /// and inlining one is refused (FA-REF-128). `None` when the book has no
    /// published state to produce against (publish one with
    /// [`Book::checkpoint`]) or `state` is not on the chain.
    pub fn produce_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_bundle(
            &purposes, principal, capability, state, request,
        )))
    }

    /// [`Book::produce_bundle`] with the `extras` its recipient gets only
    /// when asked.
    pub fn produce_bundle_with(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
        extras: BundleExtras,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_bundle_with(
            &purposes, principal, capability, state, request, extras,
        )))
    }

    /// Produce a self-contained single-account totals-only balance proof bundle
    /// (`fa:totals-bundle:v1`, `fa-r8zg.55`) against a minor-1 checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_totals_only_bundle(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        account_code: &str,
        unit_code: &str,
        day: i32,
        with_movements: bool,
    ) -> Outcome<Option<ProducedBundle>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce_totals_only_bundle(
            &purposes,
            principal,
            capability,
            state,
            account_code,
            unit_code,
            day,
            with_movements,
        )))
    }
}
