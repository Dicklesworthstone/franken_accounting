//! Period lifecycle, approvals, principal keys, capabilities, close runs, drafts, and statement issuance facade methods on [`Book`].

use fa_journal::Transitioned;
use fa_time::{DateDay, PeriodDef, PeriodState, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

use super::{ApprovalSigningRequest, Book, Outcome, Store};
#[cfg(doc)]
use crate::AsyncBook;

impl Book {
    /// Journal one fiscal year's period births under schema-change authority.
    pub fn create_periods(
        &mut self,
        fiscal_year: i32,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<PeriodDef>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_periods(&purposes, fiscal_year, principal, capability)))
    }

    /// Move a period along the state machine under `capability` (plan §14:
    /// it must be `principal`'s and hold the transition's op). The period
    /// dates the control entry (`fa_journal::period::transition_date`); no
    /// caller supplies a date. The facade
    /// seals the description with fresh salt, so it cites no approvals:
    /// transitions that need approvers (Lock, SoftClosed→Reopen) are planned
    /// with [`Book::plan_transition`], a Closed or Locked period's reopen with
    /// [`Book::plan_case_reopen`]; they are approved with [`Book::approve`] and
    /// committed with [`Book::transition_planned`].
    #[allow(clippy::too_many_arguments)]
    pub fn transition_period(
        &mut self,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<Transitioned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_period(
            &purposes, period_code, t, principal, reason_code, idempotency_key, capability,
        )))
    }

    /// The requested period's current version under direct transition authority.
    /// A caller can bind its generated idempotency key to this version without
    /// reading the rest of the fiscal calendar.
    pub fn period_transition_version(
        &self,
        period_code: &str,
        transition: PeriodTransition,
        principal: VId,
        capability: &fa_journal::Capability,
        plan_only: bool,
    ) -> Outcome<Option<CommitSeq>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::period::period_transition_version(
                db, &purposes, book, period_code, transition, principal, capability, plan_only,
            )?)
        }))
    }

    /// Plan a transition without committing (Doctrine 8): the book admits
    /// direct transition authority or read-only `PeriodControl` scope before
    /// reading the period row, then authenticates the sealed proposal, period
    /// basis and policy epoch. Approvers bind its `proposal_digest`;
    /// [`Book::transition_planned`] commits that same transition under
    /// independently checked current authority. An Open from this read-only
    /// method is proposal-only. Use [`Book::plan_open_transition`] to rehearse
    /// the scheduled monetary effects required before an opening can be
    /// published.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_transition(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        let admitted = with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::period::admit_transition_plan(
                db,
                book,
                period_code,
                t,
                principal,
                capability,
            )?)
        }))?;
        if let Err(refusal) = admitted {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.plan_transition(
            &purposes, period_code, t, principal, reason_code, idempotency_key,
        ))
    }

    /// Plan the reopen of a Closed or Locked period to `to` under
    /// restatement case `case` (plan §7.3, §8.3), which must be Approved and
    /// affect the period. Read authority over the whole book admits the case
    /// before it is observed. Two Human approvers, none of whom prepared an
    /// entry of the case, approve the plan's digest, and
    /// [`Book::transition_planned`] commits it.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_case_reopen(
        &self,
        capability: &fa_policy::Capability,
        period_code: &str,
        to: PeriodState,
        case: u32,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.plan_case_reopen(
            &purposes, capability, period_code, to, case, principal, reason_code, idempotency_key,
        ))
    }

    /// The digest an approval of `plan` binds; refuses an unsigned, changed
    /// or foreign plan and a book that no longer reproduces its proposal.
    pub fn plan_digest(&self, plan: &fa_journal::TransitionPlan) -> Outcome<[u8; 32]> {
        with_store!(&self.store, core => core.plan_digest(plan))
    }

    /// Rehearse a period opening and authenticate its exact scheduled
    /// reversals and blocked outcomes. No transaction is published. The
    /// current capability must authorize the opening and its monetary effects;
    /// a later change to those effects invalidates the plan before publication.
    pub fn plan_open_transition(
        &mut self,
        period_code: &str,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_open_transition(
            &purposes, period_code, principal, reason_code, idempotency_key, capability,
        )))
    }

    /// Commit the authenticated planned transition under `capability`,
    /// citing `approvals` of its proposal digest. A changed transition,
    /// period or policy refuses with PlanInvalidated even when no approval
    /// is required. Exact recorded retries retain their original outcome;
    /// current authority is required on every call.
    pub fn transition_planned(
        &mut self,
        plan: &fa_journal::TransitionPlan,
        t: PeriodTransition,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<Transitioned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transition_planned(
            &purposes, plan, t, capability, approvals,
        )))
    }

    /// Record an approval of `proposal_digest` under `capability` (plan
    /// §14.3): a journaled object bound to the digest and the current
    /// security policy epoch. The capability must hold `approve`, and the
    /// approval is signed with the key set by
    /// [`Book::sign_with_principal_key`]; with none set it is refused
    /// (FA-REF-205; [`AsyncBook::approve`]).
    pub fn approve(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve(&purposes, capability, proposal_digest)))
    }

    /// Prepare the public approval body and registered key coordinates
    /// without publishing ([`AsyncBook::prepare_approval_signature`]).
    pub fn prepare_approval_signature(
        &self,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.prepare_approval_signature(
            &purposes, capability, proposal_digest,
        ))
    }

    /// Prepare a public signing transcript for a fully admitted entry
    /// ([`AsyncBook::prepare_entry_approval_signature`]).
    pub fn prepare_entry_approval_signature(
        &self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.prepare_entry_approval_signature(
            &purposes, capability, proposal,
        ))
    }

    /// Publish the reviewed entry's approval with the client's signature
    /// ([`AsyncBook::approve_entry_detached`]).
    pub fn approve_entry_detached(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry_detached(
            &purposes, capability, proposal, signature,
        )))
    }

    /// Record an externally signed approval under current authority
    /// ([`AsyncBook::approve_detached`]). Only the public signature crosses
    /// this boundary; the handle never receives or retains the client's key.
    pub fn approve_detached(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_detached(
            &purposes, capability, proposal_digest, signature,
        )))
    }

    /// [`Self::approve`] signed with the principal's key (plan §14.5,
    /// fa-kae; [`AsyncBook::approve_signed`]).
    pub fn approve_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_signed(&purposes, capability, proposal_digest, key)))
    }

    /// Record an Appendix A scoped approval binding `proposal_digest` with
    /// optional `effects_digest` and/or `target_coordinate`
    /// ([`AsyncBook::approve_scoped`]).
    pub fn approve_scoped(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_scoped(&purposes, capability, proposal_digest, effects_digest, target_coordinate)))
    }

    /// [`Self::approve_scoped`] signed with the principal's key
    /// ([`AsyncBook::approve_scoped_signed`]).
    pub fn approve_scoped_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_scoped_signed(&purposes, capability, proposal_digest, effects_digest, target_coordinate, key)))
    }

    /// Admit an exact entry approval without publishing or reading its
    /// signing key ([`AsyncBook::admit_entry_approval`]).
    pub fn admit_entry_approval(
        &self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.admit_entry_approval(&purposes, capability, proposal))
    }

    /// Approve an exact entry payload, deriving its digest and admitting
    /// its complete scope together. Issued capabilities can restrict an
    /// ordinary Original/Adjusting entry by class, account subtree, period,
    /// effective date and per-leg amount. Configured principal signing
    /// applies as it does to [`Self::approve`].
    pub fn approve_entry(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry(&purposes, capability, proposal)))
    }

    /// [`Self::approve_entry`] signed with the principal's registered key.
    pub fn approve_entry_signed(
        &mut self,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_entry_signed(&purposes, capability, proposal, key)))
    }

    /// Sign every approval and attestation this handle records with `key`,
    /// the client's principal key ([`AsyncBook::sign_with_principal_key`]).
    pub fn sign_with_principal_key(&mut self, key: fa_notary::SigningKey) {
        with_store!(&mut self.store, core => core.sign_with_principal_key(key))
    }

    /// Register `key` as the next generation of the capability holder's
    /// signing-key chain, endorsed by its current key when it has one
    /// ([`AsyncBook::register_principal_key`]).
    #[allow(clippy::too_many_arguments)]
    pub fn register_principal_key(
        &mut self,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        endorse: Option<&fa_notary::SigningKey>,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::KeyRegistered> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.register_principal_key(
            &purposes, capability, key, endorse, effective_date, idempotency_key, description,
        )))
    }

    /// Retire the current signing key of the capability holder.
    pub fn retire_principal_key(
        &mut self,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retire_principal_key(
            &purposes, capability, key, effective_date, idempotency_key, description,
        )))
    }

    /// Publish a retirement already signed by the capability holder's key.
    pub fn retire_principal_key_detached(
        &mut self,
        capability: fa_journal::Capability,
        retirement: fa_policy::principal_key::PrincipalKeyRetirement,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retire_principal_key_detached(
            &purposes, capability, retirement, effective_date, idempotency_key, description,
        )))
    }

    /// `principal`'s signing-key chain as the journal records it.
    /// Admits whole-book `Read` or `principal`'s own current `Approve`
    /// (`PolicyControl`) authority for key registration.
    pub fn principal_keys(
        &self,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Vec<fa_journal::KeyGeneration>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.principal_keys(&purposes, capability, principal))
    }

    /// Journal a new `Principal` metadata generation (plan §4.6, §14.3,
    /// bead fa-651f), materializing its immutable `PolicyControl` entry and
    /// `label::PRINCIPAL` graph vertex atomically.
    pub fn register_principal(
        &mut self,
        capability: fa_journal::Capability,
        record: fa_policy::PrincipalRecord,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::PrincipalRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.register_principal(
            &purposes, capability, record, effective_date, idempotency_key, description,
        )))
    }

    /// Doctrine-8 capability-admitted read of `principal`'s latest journaled
    /// metadata generation at the current frontier.
    pub fn current_principal(
        &self,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Option<fa_journal::RegisteredPrincipal>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.current_principal_for(&purposes, capability, principal))
    }

    /// Doctrine-8 capability-admitted read of `principal`'s journaled metadata
    /// generation as of recorded sequence `at`.
    pub fn principal_at(
        &self,
        capability: &fa_policy::Capability,
        principal: VId,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::RegisteredPrincipal>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.principal_at_for(&purposes, capability, principal, at))
    }

    /// Revoke a capability by its commitment under `capability` (plan §14.2):
    /// one `PolicyControl` entry carrying `ControlPayload::CapabilityEvent { Revoke }`.
    /// The capability must hold `issue_capability`.
    pub fn revoke_capability(
        &mut self,
        capability: fa_journal::Capability,
        revoked_commitment: [u8; 32],
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Revoked> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.revoke_capability(
            &purposes, capability, revoked_commitment, effective_date, idempotency_key, description,
        )))
    }

    /// Prepare a holder-bound capability issuance without writing, returning
    /// the exact sealed `proposal_digest` for independent Human approvals
    /// ([`AsyncBook::prepare_capability_issuance`]).
    pub fn prepare_capability_issuance(
        &mut self,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<crate::CapabilityIssuancePlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => core.prepare_capability_issuance(
            &purposes, capability, issued, effective_date, idempotency_key, description,
        ))
    }

    /// Issue a holder-bound capability from a prepared [`crate::CapabilityIssuancePlan`]
    /// with independent Human `approvals` ([`AsyncBook::issue_capability_approved`]).
    pub fn issue_capability_approved(
        &mut self,
        capability: fa_journal::Capability,
        plan: &crate::CapabilityIssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::Issued> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.issue_capability_approved(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Issue a holder-bound capability under `capability` (plan §14.2,
    /// fa-v62). The capability must hold `issue_capability`, and the issued
    /// one may not widen it.
    pub fn issue_capability(
        &mut self,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Issued> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.issue_capability(
            &purposes, capability, issued, effective_date, idempotency_key, description,
        )))
    }

    /// Every capability this book issued, with its revocation state (Doctrine 8).
    pub fn issued_capabilities(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::IssuedCapability>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.issued_capabilities(&scope.purposes))?,
        ))
    }

    /// The capability issued at `commitment`, from the journal (Doctrine 8).
    pub fn issued_capability(
        &self,
        capability: &fa_policy::Capability,
        commitment: &[u8; 32],
    ) -> Outcome<Option<fa_journal::IssuedCapability>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.issued_capability(&scope.purposes, commitment))?,
        ))
    }

    pub(crate) fn start_reviewed_close_run(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.start_close_run(
            &purposes, capability, name, period, tasks, description,
        )))
    }

    /// Validate a close declaration and its pending reviews before those
    /// reviews are retained. Opening the run still requires retained reviews.
    pub fn preflight_close_run(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.preflight_close_run(
            &purposes, capability, name, period, tasks, description, reviews,
        )))
    }

    /// Journal an immutable close graph. Applications selecting retained
    /// review certificates should use [`Book::start_close_run`].
    pub fn create_close_run(
        &mut self,
        definition: &fa_journal::close_run::CloseRunDefinition,
        capability: &fa_journal::Capability,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_close_run(
            &purposes, definition, capability, description,
        )))
    }

    /// Durable task state and dependency readiness under current authority.
    pub fn close_run_status(
        &mut self,
        name: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::close_run::CloseRunView>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_run_status(&purposes, name, capability)))
    }

    pub(crate) fn admit_close_run_bank_sources(
        &self,
        name: &str,
        task: Option<&str>,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_close_run_bank_sources(
            &self.purposes(), name, task, known_at, capability,
        ))
    }

    pub(crate) fn verify_close_run_checkpoints(
        &mut self,
        name: &str,
        capability: &fa_journal::Capability,
        replay_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_close_run_checkpoints(&purposes, name, capability, replay_at)))
    }

    /// Authenticate an issued statement, fully replay its retained report and
    /// require its accounting source to remain unchanged at the selected prefix.
    /// This check records neither a new issuance nor a close completion.
    pub fn verify_statement_issuance_checkpoint(
        &mut self,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_statement_issuance_checkpoint(
            &purposes, period, ordinal, known_at, capability,
        )))
    }

    pub(crate) fn replay_statement_issuance_checkpoint(
        &mut self,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::CompletedCloseStatement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.replay_statement_issuance_checkpoint(&purposes, period, ordinal, known_at, capability)
        ))
    }

    pub(crate) fn statement_issuance_basis_at(
        &mut self,
        period: &str,
        ordinal: u32,
        at: CommitSeq,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.statement_issuance_basis_at(&purposes, period, ordinal, at, capability)))
    }

    /// Verify a statement's current or historical reconciliation for a close
    /// period under current whole-book Read and Reconcile authority. This
    /// exposes the immutable basis without recording a task or attestation.
    pub fn verify_bank_reconciliation_checkpoint(
        &mut self,
        manifest_oid: fa_model::Oid,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankReconciliationCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_bank_reconciliation_checkpoint(
            &purposes, manifest_oid, period, known_at, capability,
        )))
    }

    /// Verify complete coverage of all registered bank instruments using the
    /// explicitly selected native reconciliation manifests. An empty list
    /// succeeds only for an authenticated empty BankAccount inventory.
    pub fn verify_bank_instrument_coverage_checkpoint(
        &mut self,
        manifest_oids: &[fa_model::Oid],
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
        core.verify_bank_instrument_coverage_checkpoint(
            &purposes, manifest_oids, period, known_at, capability,
        )))
    }

    /// Discover the exact retained manifest set for a period close. Every
    /// registered bank must have one unambiguous reconciliation at the cutoff.
    pub fn discover_bank_instrument_coverage(
        &mut self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.discover_bank_instrument_coverage(&purposes, period, known_at, capability)
        ))
    }

    /// Prepare the exact period-transition proposal for a ready close task.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_close_task_transition(
        &mut self,
        name: &str,
        task: &str,
        capability: &fa_journal::Capability,
        reason_code: u16,
        key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_close_task_transition(
            &purposes, name, task, capability, reason_code, key, description,
        )))
    }

    /// Publish one ready task with its durable completion in the same commit.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_close_task(
        &mut self,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.execute_close_task(
            &purposes, name, task, capability, description, transition_plan, approvals,
        )))
    }

    /// Publish the selected close task only if its retained combined rehearsal
    /// still matches the durable run state and current task selection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_close_task_with_review(
        &mut self,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
        review: Option<fa_journal::close_run::CloseTaskReview>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.execute_close_task_with_review(
            &purposes, name, task, capability, description, transition_plan, approvals, review,
        )))
    }

    /// Open the draft `name` owned by the capability's holder (plan §15.2,
    /// fa-s7x). An Agent works on its draft; trunk changes only when a
    /// Human holding `approve` promotes it.
    pub fn open_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Rehearse `intent` through the posting pipeline and journal it into
    /// the open draft `name`; a refused intent never enters the draft.
    pub fn plan_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_into_draft(
            &purposes, capability, name, intent,
        )))
    }

    /// Stage an allocation whose source balance must remain as reviewed.
    pub fn plan_balance_allocation_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
        source: fa_journal::allocation::BalanceSource,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation_into_draft(
            &purposes, capability, name, intent, source,
        )))
    }

    /// Append an ordered PostBatch to a draft atomically, without posting its
    /// members to trunk. Current authority and every posting law still apply.
    pub fn plan_batch_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_batch_into_draft(
            &purposes, capability, name, batch,
        )))
    }

    /// Stage the posting members of a reviewed FX inventory at its current
    /// scope, or return the retained receipt for an exact retry.
    pub fn plan_fx_close_batch_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
        selected: &[crate::PreparedFxRevaluation],
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_fx_close_batch_into_draft(
            &purposes, capability, name, batch, selected,
        )))
    }

    /// Rehearse and retain an atomic correction pair in an empty draft.
    /// An independent promoter publishes both reviewed entries together.
    pub fn plan_correction_into_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        reversal: fa_journal::PostIntent,
        replacement: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_correction_into_draft(
            &purposes, capability, name, reversal, replacement,
        )))
    }

    /// Rehearse this owner's retained draft members without publishing them.
    /// Returns their resolved entries, or `None` for an empty open draft.
    pub fn preview_draft(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftPreview>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.preview_draft(
            &purposes, capability, name,
        )))
    }

    /// Original resolved draft entries for dependent request construction.
    /// Retained targets remain readable by the owner after discard or drift;
    /// preparing a new append still revalidates the complete draft.
    pub fn draft_entries(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Vec<fa_model::Entry>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_entries(
            &purposes, capability, name,
        )))
    }

    /// Promote the draft `name`: its intents post to trunk as one batch,
    /// each admitted again under current policy.
    pub fn promote_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftPromoted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Promote only the exact source reviewed by draft diff or bank match.
    /// A matching retry returns the original receipt even after later commits.
    pub fn promote_reviewed_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
        expected_source: [u8; 32],
    ) -> Outcome<fa_journal::DraftPromoted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_reviewed_draft(
            &purposes, capability, name, effective_date, description, expected_source,
        )))
    }

    /// Discard the open draft `name`; nothing is deleted.
    pub fn discard_draft(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.discard_draft(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// Pre-observation base admission for `promote_draft` (`FA-INV-10`,
    /// `fa-0hs4.24`).
    pub fn admit_draft_promote(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_draft_promote(&self.purposes(), capability, name))
    }

    /// Admit and read the draft `name` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn draft_admitted(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftView>> {
        with_store!(&self.store, core => core.draft_admitted(&self.purposes(), capability, name))
    }

    /// Admit and list drafts visible to `capability` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn drafts_admitted(
        &self,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::DraftView>> {
        with_store!(&self.store, core => core.drafts_admitted(&self.purposes(), capability))
    }

    /// The draft `name` as its records state it under read authority (Doctrine 8).
    pub fn draft(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftView>> {
        self.draft_admitted(capability, name)
    }

    /// Every draft of the book visible to `capability` (Doctrine 8).
    pub fn drafts(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::DraftView>> {
        self.drafts_admitted(capability)
    }

    /// Admit `capability` for statement issuance (`IssuanceControl::Issue`)
    /// before observing control dates, ticks, or period state (doctrine 8).
    pub fn admit_statement_issuance(&self, capability: &fa_journal::Capability) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_statement_issuance(&self.purposes(), capability))
    }

    /// Plan the issuance of the retained statement certificate `certificate`
    /// for `period` to `issued_to` (plan §12.5, Appendix B
    /// `IssueStatements`, bead fa-wrrw): `close` and `read` are admitted
    /// first; the certificate must be a trunk statement certificate of this
    /// book reporting `period` (omit it when the certificate reports one).
    /// Nothing is written; an approver who is not the planner approves the
    /// plan's proposal digest, and [`Self::issue_statements`] commits it.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_statement_issuance(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::IssuancePlan> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.plan_statement_issuance(
            &purposes, capability, certificate, period, issued_to, document, effective_date,
            idempotency_key,
        )))
    }

    /// Journal a planned statement issuance under `capability` and the cited
    /// `approvals` (plan §12.5, bead fa-wrrw). The period's first issuance is
    /// what `AS ORIGINALLY REPORTED` reads from then on.
    pub fn issue_statements(
        &mut self,
        capability: &fa_journal::Capability,
        plan: fa_journal::IssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::StatementsIssued> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.issue_statements(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Where `AS ISSUED TO <audience>` pins `period`'s reads (plan §7.4): the
    /// period's first issuance to `audience` (FA-REF-173 when there is none).
    pub fn issued_to(
        &self,
        capability: &fa_policy::Capability,
        period: &str,
        audience: fa_journal::IssuedTo,
    ) -> Outcome<fa_journal::IssuanceRecord> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = scope.admit_periods(&[period], None)? {
            return Ok(Err(refusal));
        }
        with_store!(&self.store, core => core.issued_to(&scope.purposes, period, audience))
    }

    /// Where `AS REPORTED IN <certificate>` pins `period`'s reads (plan
    /// §7.4): the known-at of a retained trunk statement certificate that
    /// reports `period` (FA-REF-174 otherwise), read under `capability`.
    pub fn reported_in(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<fgdb_types::CommitSeq> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.reported_in(
            &purposes, capability, certificate, period,
        )))
    }

    /// Read the exact retained statement behind `AS REPORTED IN`, preserving
    /// the approved custom layout, valuation basis and presentation settings.
    /// The certificate must report `period` and belong to this book's trunk.
    pub fn reported_statement(
        &self,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<crate::ReportCertificate> {
        let purposes = self.purposes();
        with_store!(&self.store, core => self.runtime.block_on(core.reported_statement(
            &purposes, capability, certificate, period,
        )))
    }

    /// Every statement issuance of `period`, by ordinal, or of the book.
    pub fn statement_issuances(
        &self,
        capability: &fa_policy::Capability,
        period: Option<&str>,
    ) -> Outcome<Vec<fa_journal::IssuanceRecord>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.statement_issuances(&scope.purposes, period))?,
        ))
    }

    /// Build the canonical `PolicyControl` proposal to activate or rotate a
    /// journaled [`fa_journal::WitnessPolicyRecord`] (`fa-qtfd`, Doctrine 8).
    pub fn prepare_witness_policy(
        &self,
        capability: &fa_policy::Capability,
        preparer: VId,
        record: &fa_journal::WitnessPolicyRecord,
        effective_date: fa_time::DateDay,
        idempotency_key: &[u8],
        description: fa_model::Erasable<String>,
    ) -> Outcome<fa_model::EntryPayload> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::RuleChange,
            "preparing a witness policy proposal",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        Ok(Ok(
            with_store!(&self.store, core => core.prepare_witness_policy(
                preparer, record, effective_date, idempotency_key, description,
            ))?,
        ))
    }

    /// Activate or rotate the book's journaled `WitnessPolicy` under dual Human
    /// control (`fa-qtfd`).
    pub fn activate_witness_policy(
        &mut self,
        capability: fa_journal::Capability,
        record: fa_journal::WitnessPolicyRecord,
        proposal: fa_model::EntryPayload,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::WitnessPolicyActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_witness_policy(
            &purposes, capability, record, proposal, approvals,
        )))
    }

    /// Doctrine-8 capability-admitted read of the active `WitnessPolicy` at the
    /// current frontier (`None` before first activation).
    pub fn current_witness_policy(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::ActiveWitnessPolicy>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.current_witness_policy_for(&purposes, capability))
    }

    /// Doctrine-8 capability-admitted read of the active `WitnessPolicy` as
    /// known at recorded sequence `at`.
    pub fn witness_policy_at(
        &self,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::ActiveWitnessPolicy>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.witness_policy_at_for(&purposes, capability, at))
    }

    /// Doctrine-8 capability-admitted read of the complete `WitnessPolicy`
    /// generation chain as known at recorded sequence `at`.
    pub fn witness_policy_history_at(
        &self,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Vec<fa_journal::ActiveWitnessPolicy>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.witness_policy_history_at_for(&purposes, capability, at))
    }
}
