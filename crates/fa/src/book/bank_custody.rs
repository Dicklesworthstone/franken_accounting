//! Import runs, bank statement matching/reconciliation, custody, legal holds, retention, book-to-book reconciliation, redaction, attestations, and register assertions on [`Book`].

use fa_journal::Refusal;
use fa_model::Erasable;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, Outcome, Store};

impl Book {
    /// Record an import run (plan §9.3): the batch's documents and their
    /// receipts, and the run's `ImportControl` receipt, in one commit.
    /// `description` is sealed under the book key with fresh entropy.
    #[allow(clippy::too_many_arguments)]
    pub fn import_run(
        &mut self,
        capability: &fa_journal::Capability,
        source: fa_model::IntakeSource,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
        documents: Vec<fa_journal::Document>,
    ) -> Outcome<fa_journal::ImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_run(
            &purposes, capability, source, idempotency_key, effective_date, description, documents,
        )))
    }

    /// Resolve one registered bank instrument under current intake authority
    /// before opening the caller's source.
    pub fn bank_import_target(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
    ) -> Outcome<crate::bank::BankImportTarget> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_import_target(
            &purposes, capability, code,
        )))
    }

    /// Import with the instrument's current, unique account and currency.
    pub fn import_bank_statement_for_instrument(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
        request: crate::bank::BankImportRequest,
        layout: Option<crate::bank::BankCsvLayout>,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement_for_instrument(
            &purposes, capability, code, request, layout,
        )))
    }

    /// Retain one internally balanced bank statement, its canonical parsed
    /// lines and the parser/account manifest in one atomic Docket import.
    /// Current read, post and reconcile authority are required; an exact
    /// repeat returns the original receipt without another publication.
    pub fn import_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankImportRequest,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Import exact original bank CSV bytes using a retained explicit layout.
    pub fn import_bank_statement_with_layout(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankImportRequest,
        layout: crate::bank::BankCsvLayout,
    ) -> Outcome<crate::bank::BankImportRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.import_bank_statement_with_layout(
            &purposes,
            capability,
            request,
            layout,
        )))
    }

    /// Reconstruct open AR through the fiscal cutoff at the same
    /// authorized checkpoint used by fiscal JET and Benford.
    pub fn fiscal_receivables(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::fiscal_audit::FiscalRequest,
    ) -> Outcome<crate::fiscal_audit::FiscalReceivables> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fiscal_receivables(
            &purposes, capability, request,
        )))
    }

    /// Run one family over whole entries in the registered fiscal year.
    pub fn fiscal_procedures(
        &mut self,
        capability: &fa_policy::Capability,
        request: &crate::fiscal_audit::FiscalRequest,
        family: crate::fiscal_audit::FiscalFamily,
        budget: Option<u64>,
    ) -> Outcome<crate::fiscal_audit::FiscalRuns> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fiscal_procedures(
            &purposes, capability, request, family, budget,
        )))
    }

    /// Resolve the bank inventory at the caller's admitted prefix before
    /// opening any statement. As in a close checkpoint, verify the entry
    /// history too, so a missing control cannot hide a duplicate mapping.
    pub(crate) fn bank_review_instruments(
        &mut self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::ReaSnapshot)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_review_instruments(
            &purposes, capability, known_at,
        )))
    }

    /// Resolve a unique BankAccount and its eligible ledger leaf at the
    /// selected prefix under current authority, before receiving statement bytes.
    pub fn bank_preview_target(
        &mut self,
        capability: &fa_journal::Capability,
        code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, fa_journal::InstrumentRow)> {
        let purposes = self.purposes();
        let target = with_store!(&mut self.store, core => self.runtime.block_on(core.bank_target(
            &purposes, capability, code, known_at,
        )))?;
        Ok(target.map(|(at, instrument, _)| (at, instrument)))
    }

    /// Admit the open draft's owner before a bank record is added to it.
    pub fn admit_draft_bank(&self, capability: &fa_journal::Capability, name: &str) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_draft_bank(&self.purposes(), capability, name))
    }

    pub(crate) fn bank_import_retained(
        &self,
        input: &crate::bank::BankPreview,
        at: CommitSeq,
    ) -> Result<bool, crate::BookError> {
        with_store!(&self.store, core => core.bank_import_retained(&self.purposes(), input, at))
    }

    /// Admit the open draft's owner and resolve its bank before opening
    /// an input stream. A draft append does not require trunk write authority.
    pub fn draft_bank_target(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        instrument: &str,
    ) -> Outcome<crate::bank::BankImportTarget> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_bank_target(
            &cx, capability, name, instrument,
        )))
    }

    /// Seal the statement as a draft source. The receipt refers to a
    /// DraftControl entry, never an ordinary Docket import.
    pub fn plan_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        instrument: &str,
        request: crate::bank::BankImportRequest,
    ) -> Outcome<(fa_journal::DraftRecorded, crate::bank::BankImportManifest)> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_bank_statement(
            &cx, capability, name, instrument, request,
        )))
    }

    pub(crate) fn unique_draft_bank_source(
        &self,
        capability: &fa_journal::Capability,
        request: &fa_journal::DraftRehearsalRequest,
        instrument: Option<VId>,
    ) -> Outcome<(VId, fa_model::Oid)> {
        let cx = self.purposes();
        with_store!(&self.store, core => core.query(&cx, |db, book| {
            Ok(fa_journal::draft::bank::unique_source(
                db, &cx, book, capability, request, instrument,
            )?)
        }))
    }

    pub(crate) fn read_draft_bank_source(
        &self,
        capability: &fa_journal::Capability,
        request: &fa_journal::DraftRehearsalRequest,
        instrument: VId,
        manifest: fa_model::Oid,
    ) -> Outcome<(fa_journal::DraftSourceRecord, Vec<u8>)> {
        let cx = self.purposes();
        with_store!(&self.store, core => core.query(&cx, |db, book| {
            Ok(fa_journal::draft::bank::read(
                db, &cx, book, capability, request, instrument, manifest,
            )?)
        }))
    }

    /// Called after bank matching has admitted the selected prefix and
    /// hydrated its history. The journal checks read authority again.
    pub(crate) fn bank_draft_opening(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        known_at: CommitSeq,
    ) -> Outcome<Option<(fa_journal::DraftBody, fa_journal::DraftSourceRecord)>> {
        let purposes = self.purposes();
        let request = fa_journal::DraftRehearsalRequest {
            name: name.to_owned(),
            known_at,
        };
        with_store!(&self.store, core => core.query(&purposes, |db, book| {
            Ok(fa_journal::draft::empty_draft_opening(
                db, &purposes, book, capability, &request,
            )?)
        }))
    }

    pub(crate) fn bank_input_history(
        &mut self,
        capability: &fa_journal::Capability,
        previous_manifest: Option<fa_model::Oid>,
        statement_oid: fa_model::Oid,
        known_at: CommitSeq,
    ) -> Outcome<crate::bank::BankInputHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_input_history(
            &purposes, capability, previous_manifest, statement_oid, known_at,
        )))
    }

    pub(crate) fn match_bank_preview(
        &mut self,
        capability: &fa_journal::Capability,
        input: &crate::bank::BankPreview,
        at: CommitSeq,
        date_window_days: u32,
    ) -> Outcome<crate::bank::BankMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_bank_preview(
            &purposes, capability, input, at, date_window_days,
        )))
    }

    /// Reopen and verify a retained bank import, then return deterministic
    /// exact-amount/date/reference proposals at one journal prefix. The
    /// capability holds read and reconcile; this confirms no match and posts
    /// no monetary entry or reconciliation lock.
    pub fn match_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankMatchRequest,
    ) -> Outcome<crate::bank::BankMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Compare one item in three retained CSV documents under current source
    /// disclosure and reconcile authority. The result is advisory and its
    /// digest can be replayed at the returned historical prefix; no payment,
    /// match confirmation or certificate is published.
    pub fn match_three_way(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::matching::ThreeWayMatchRequest,
    ) -> Outcome<crate::matching::ThreeWayMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_three_way(
            &purposes, capability, request,
        )))
    }

    /// Compare every item across three complete retained purchase documents,
    /// including missing lines, under current source-disclosure authority.
    pub fn match_three_way_documents(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::matching::ThreeWayDocumentMatchRequest,
    ) -> Outcome<crate::matching::ThreeWayDocumentMatchReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.match_three_way_documents(
            &purposes, capability, request,
        )))
    }

    /// Confirm one exact retained bank-line proposal. Its immutable receipt
    /// binds the actual cash-leg ordinal and the current confirming principal.
    pub fn confirm_bank_statement_match(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankConfirmationRequest,
    ) -> Outcome<crate::bank::BankMatchRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.confirm_bank_statement_match(
            &purposes, capability, request,
        )))
    }

    /// The immutable confirmation inventory for one retained bank statement
    /// at a selected journal prefix, under current source-read authority.
    pub fn bank_confirmation_status(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankStatusRequest,
    ) -> Outcome<crate::bank::BankConfirmationStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_confirmation_status(
            &purposes, capability, request,
        )))
    }

    /// Attest a retained statement's exact cumulative cash closing at the
    /// explicitly reviewed prefix. The native commit establishes the account's
    /// reconciliation cutoff without posting or modifying any amount.
    pub fn reconcile_bank_statement(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankReconciliationRequest,
    ) -> Outcome<crate::bank::BankReconciliationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.reconcile_bank_statement(
            &purposes, capability, request,
        )))
    }

    /// Close a statement with explicit immutable uncleared cash-leg references.
    /// The kernel derives the amounts and checks the bridge; it posts no money.
    pub fn reconcile_bank_statement_with_outstanding(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankReconciliationRequest,
        outstanding: Vec<crate::bank::BankOutstandingLeg>,
    ) -> Outcome<crate::bank::BankReconciliationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.reconcile_bank_statement_with_outstanding(
            &purposes, capability, request, outstanding,
        )))
    }

    /// Reverify each original closing claim and compare its cash contribution
    /// and active match sets with one selected prefix under current authority.
    /// No governed statement or counterparty text is disclosed.
    pub fn bank_reconciliation_status(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankStatusRequest,
    ) -> Outcome<crate::bank::BankReconciliationStatus> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_reconciliation_status(
            &purposes, capability, request,
        )))
    }

    /// Admit an explicit metadata history selector without hydrating the
    /// retained prefix. Current authority precedes the host's book stamp.
    pub fn admit_bank_match_history(
        &self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        with_store!(&self.store, core => core.admit_bank_match_history(
            &self.purposes(), capability, known_at,
        ))
    }

    /// Metadata-only immutable match and unmatch history. Current Read and
    /// Reconcile authority must reach the selected prefix before native
    /// history is hydrated; source document bytes are not disclosed.
    pub fn bank_match_history(
        &mut self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
        statement_oid: Option<fa_model::Oid>,
    ) -> Outcome<crate::bank::BankMatchHistory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bank_match_history(
            &purposes, capability, known_at, statement_oid,
        )))
    }

    /// Append an attributable release of one exact bank confirmation without
    /// modifying the original fact or posting a monetary journal entry.
    pub fn unmatch_bank_match(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankUnmatchRequest,
    ) -> Outcome<crate::bank::BankUnmatchRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.unmatch_bank_match(
            &purposes, capability, request,
        )))
    }

    /// Record which cash legs a person says explain one or more bank lines,
    /// with a reason, for a second person to confirm. It claims nothing.
    pub fn propose_bank_match(
        &mut self,
        capability: &fa_journal::Capability,
        request: crate::bank::BankProposalRequest,
    ) -> Outcome<crate::bank::BankProposalRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_bank_match(
            &purposes, capability, request,
        )))
    }

    /// Record the same in the holder's own open draft, which is how an agent
    /// proposes. A draft append does not require trunk write authority.
    pub fn propose_bank_match_in_draft(
        &mut self,
        capability: &fa_journal::Capability,
        draft: &str,
        request: crate::bank::BankProposalRequest,
    ) -> Outcome<crate::bank::BankProposalRecorded> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_bank_match_in_draft(
            &cx, capability, draft, request,
        )))
    }

    /// Every selection that the draft `name` proposes, confirmed or not,
    /// oldest first, for a whole-book reader who may see the draft.
    pub fn draft_bank_proposals(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Vec<crate::bank::BankProposal>> {
        let cx = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.draft_bank_proposals(
            &cx, capability, name,
        )))
    }

    /// Confirm a recorded selection as its second person, one match per bank
    /// line in one commit. An exact retry returns the original matches.
    pub fn confirm_bank_proposal(
        &mut self,
        capability: &fa_journal::Capability,
        proposal: VId,
    ) -> Outcome<Vec<crate::bank::BankMatchRecorded>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.confirm_bank_proposal(
            &purposes, capability, proposal,
        )))
    }

    /// Let one person confirm the bank matches they selected themselves, or
    /// stop letting them, under a Human's SchemaChange authority.
    pub fn record_bank_self_confirmation(
        &mut self,
        capability: &fa_journal::Capability,
        allowed: bool,
        reason: &str,
        idempotency_key: &[u8],
    ) -> Outcome<crate::bank::BankSelfConfirmationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_bank_self_confirmation(
            &purposes, capability, allowed, reason, idempotency_key,
        )))
    }

    /// Every such setting recorded by `known_at` (the head when `None`),
    /// oldest first, with the prefix it was read at.
    pub fn bank_self_confirmations(
        &self,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, Vec<crate::bank::BankSelfConfirmationRecorded>)> {
        with_store!(&self.store, core => core.bank_self_confirmations(
            &self.purposes(), capability, known_at,
        ))
    }

    /// The receipt of the import run whose control entry is `run`.
    pub fn read_run(
        &self,
        capability: &fa_policy::Capability,
        run: VId,
    ) -> Outcome<Option<fa_journal::RunReceipt>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.read_run(&scope.purposes, run))?,
        ))
    }

    /// Hand the document at `document` on from the capability's holder (its
    /// current custodian) to `to`, as a journaled custody event.
    pub fn transfer_custody(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        to: VId,
    ) -> Outcome<fa_journal::CustodyMoved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.transfer_custody(
            &purposes, capability, document, to,
        )))
    }

    /// The document's chain of custody, verified, oldest first.
    pub fn custody_chain(
        &self,
        capability: &fa_policy::Capability,
        document: &fa_model::Oid,
    ) -> Outcome<Vec<(fa_journal::CustodyEvent, CommitSeq)>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.custody_chain(&scope.purposes, document))?,
        ))
    }

    /// Place a legal hold (plan §8.5) over `reach` — named entries,
    /// documents or parties of this book, or everything it recorded through
    /// a sequence — on the authority of the document `authority`, as the
    /// capability's holder. Each held subject is pinned against erasure,
    /// garbage collection and retention expiry until the hold is released.
    pub fn place_legal_hold(
        &mut self,
        capability: &fa_journal::Capability,
        reach: fa_journal::HoldReach,
        authority: &fa_model::Oid,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::LegalHoldPlaced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.place_legal_hold(
            &purposes, capability, reach, authority, idempotency_key, effective_date, description,
        )))
    }

    /// Plan the release of `hold` by `principal` without committing: the
    /// hold must be active. Approvers bind [`Book::legal_hold_release_digest`];
    /// [`Book::release_legal_hold`] commits exactly the planned proposal.
    pub fn plan_legal_hold_release(
        &self,
        capability: &fa_policy::Capability,
        hold: VId,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ReleasePlan> {
        with_store!(&self.store, core => core.plan_legal_hold_release(
            &self.purposes(), capability, hold, principal, effective_date, idempotency_key,
        ))
    }

    /// The digest an approval of a planned release binds.
    pub fn legal_hold_release_digest(
        &self,
        plan: &fa_journal::ReleasePlan,
    ) -> Result<[u8; 32], BookError> {
        with_store!(&self.store, core => core.legal_hold_release_digest(plan))
    }

    /// Commit a planned release under `capability`, citing `approvals` of
    /// its digest (the `legal-hold-release` row: a Human other than the
    /// preparer).
    pub fn release_legal_hold(
        &mut self,
        plan: &fa_journal::ReleasePlan,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<fa_journal::LegalHoldReleased> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.release_legal_hold(
            &purposes, plan, capability, approvals,
        )))
    }

    /// The legal hold placed as `hold`, with its release if one is recorded.
    pub fn legal_hold(
        &self,
        capability: &fa_policy::Capability,
        hold: VId,
    ) -> Outcome<Option<fa_journal::LegalHold>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.legal_hold(&scope.purposes, hold))?,
        ))
    }

    /// Build the replayable investigator workpaper for a party-scoped legal
    /// hold under whole-book read authority (checked before observation,
    /// Doctrine 8; bead fa-newk).
    pub fn party_hold_workpaper(
        &self,
        capability: &fa_policy::Capability,
        spec: &crate::PartyHoldWorkpaperSpec,
    ) -> Outcome<crate::PartyHoldWorkpaper> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.party_hold_workpaper(&scope.purposes, spec))
    }

    /// Build the sealed `PolicyControl` proposal that activates `policy`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`Book::activate_retention_policy`].
    pub fn prepare_retention_activation(
        &self,
        principal: VId,
        policy: &fa_journal::RetentionPolicy,
        idempotency_key: &[u8],
        description: &str,
    ) -> Result<fa_model::EntryPayload, BookError> {
        with_store!(&self.store, core => core.prepare_retention_activation(
            &self.purposes(), principal, policy, idempotency_key, description,
        ))
    }

    /// Activate a [`fa_journal::RetentionPolicy`] with dual control (plan §8.5, §14.3).
    pub fn activate_retention_policy(
        &mut self,
        req: fa_journal::RetentionActivationRequest,
    ) -> Outcome<fa_journal::RetentionPolicyActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.activate_retention_policy(&purposes, req)
        ))
    }

    /// Read all active [`fa_journal::RetentionPolicy`] objects recorded in this book.
    pub fn active_retention_policies(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.active_retention_policies(&scope.purposes))?,
        ))
    }

    /// Record an external document by commitment/locator reference only; refused
    /// (`FA-REF-212`) unless an attested `ByReferenceOnly` policy is active.
    pub fn add_document_by_reference(
        &mut self,
        reference: &fa_journal::ExternalDocumentReference,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.add_document_by_reference(&purposes, reference)
        ))
    }

    /// Build the sealed `PolicyControl` proposal that activates `record`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`Book::activate_external_evidence_policy`]
    /// (Doctrine 8: requires `Op::RuleChange` before preparing).
    pub fn prepare_external_evidence_policy_activation(
        &self,
        capability: &fa_policy::Capability,
        preparer: VId,
        record: &fa_journal::ExternalEvidencePolicyRecord,
        effective_date: fa_time::DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_model::EntryPayload> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::RuleChange,
            "preparing an external evidence policy activation proposal",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        Ok(Ok(
            with_store!(&self.store, core => core.prepare_external_evidence_policy_activation(
                &self.purposes(), preparer, record, effective_date, idempotency_key, description,
            ))?,
        ))
    }

    /// Activate an attested book-level [`fa_journal::ExternalEvidencePolicyRecord`]
    /// under dual Human control (plan §9.2; `FA-INV-05.by-reference-downgrade`).
    pub fn activate_external_evidence_policy(
        &mut self,
        req: fa_journal::ExternalEvidencePolicyActivationRequest,
    ) -> Outcome<fa_journal::ExternalEvidencePolicyActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.activate_external_evidence_policy(&purposes, req)
        ))
    }

    /// Read the active attested external evidence policy at the current frontier
    /// (`None` means the default `RetainCanonicalBytes` posture).
    pub fn external_evidence_policy(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::ActiveExternalEvidencePolicy>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.external_evidence_policy(&scope.purposes))?,
        ))
    }

    /// Read the active attested external evidence policy as of historical `at`.
    pub fn external_evidence_policy_at(
        &self,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::ActiveExternalEvidencePolicy>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.external_evidence_policy_at_for(&purposes, capability, at))
    }

    /// Calibrate a registered Lantern procedure's threshold parameter on clean
    /// nonconformity scores and labeled evaluation items under this book's
    /// current security policy epoch (plan §11.9, bead fa-4psc, Doctrine 8).
    #[allow(clippy::too_many_arguments)]
    pub fn calibrate_procedure_threshold(
        &self,
        capability: &fa_policy::Capability,
        procedure_id: &str,
        parameter_name: &str,
        clean_calibration_scores: &[i128],
        labeled_eval_items: &[(i128, bool)],
        candidate_thresholds: &[i128],
        target_alpha_bps: u32,
        delta_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Outcome<fa_lantern::DetectorThresholdCard> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.calibrate_procedure_threshold(
                &scope.purposes,
                procedure_id,
                parameter_name,
                clean_calibration_scores,
                labeled_eval_items,
                candidate_thresholds,
                target_alpha_bps,
                delta_bps,
                requested_policy_epoch,
            ))?,
        ))
    }

    /// Run exact integer e-BH FDR control across a multi-procedure Lantern
    /// findings set under this book's current security policy epoch
    /// (plan §11.10, bead fa-4psc, Doctrine 8 capability-admitted).
    pub fn calibrate_findings_ebh(
        &self,
        capability: &fa_policy::Capability,
        hypotheses: &[fa_lantern::EbhFindingInput],
        target_fdr_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Outcome<fa_lantern::EbhFindingsCard> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.calibrate_findings_ebh(
                &scope.purposes,
                hypotheses,
                target_fdr_bps,
                requested_policy_epoch,
            ))?,
        ))
    }

    /// Verify all retention policies recorded in this book against their
    /// `PolicyControl` entries, canonical policy bodies, and authority documents
    /// (Doctrine 8).
    pub fn verify_retention_policies(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::RetentionVerification> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.verify_retention_policies(&scope.purposes))?,
        ))
    }

    /// Seal a binary tag payload using this book's explicitly supplied entropy capability.
    pub fn seal_tag_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<Erasable<fa_model::TagValue>, BookError> {
        with_store!(&self.store, core => core.seal_tag_bytes(&self.purposes(), bytes))
    }

    /// Anchor this book as an `AdjustmentLayer` referencing `parent_book_id`
    /// at committed sequence `parent_known_at` (plan §12.2, bead `fa-259c`).
    pub fn anchor_adjustment_layer(
        &mut self,
        capability: &fa_policy::Capability,
        parent_book_id: fa_model::Id128,
        parent_known_at: CommitSeq,
    ) -> Outcome<crate::consolidation::AdjustmentLayerAnchored> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.anchor_adjustment_layer(&purposes, capability, parent_book_id, parent_known_at)
        ))
    }

    /// Read this book's [`crate::BookKind`] (`Primary` or `AdjustmentLayer`)
    /// as known at `known_at` (`HEAD` when `None`).
    pub fn book_kind_at(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::BookKind> {
        with_store!(&self.store, core => core.book_kind_at(&self.purposes(), known_at, capability))
    }

    /// Attach a sealed `fa.book_to_book` reason-code and rule-version tag to an
    /// adjustment entry proposal before planning or posting in an `AdjustmentLayer` book.
    pub fn attach_book_to_book_tag(
        &self,
        proposal: &mut fa_model::EntryPayload,
        reason_code: crate::BookToBookReasonCode,
        rule_version_oid: fa_model::Oid,
    ) -> Result<(), BookError> {
        with_store!(&self.store, core => core.attach_book_to_book_tag(
            &self.purposes(),
            proposal,
            reason_code,
            rule_version_oid,
        ))
    }

    /// Replay a parent stock certificate against this book's retained native
    /// history under current whole-book Read authority. A content-addressed
    /// external certificate is not itself an authenticated parent source.
    pub fn replay_parent_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::consolidation::ReplayedParentTrialBalance> {
        with_store!(&self.store, core => core.replay_parent_trial_balance(
            &self.purposes(), capability, certificate,
        ))
    }

    /// Replay this adjustment layer's native stock and combine it with a
    /// complete replayed immediate parent. The returned opaque source retains
    /// every ancestor, gross posted column and unresolved reservation. Requires
    /// current whole-book Read and Reconcile authority to verify each bridge.
    pub fn replay_layered_parent_trial_balance(
        &self,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
        parent: &crate::consolidation::ReplayedParentTrialBalance,
    ) -> Outcome<crate::consolidation::ReplayedParentTrialBalance> {
        with_store!(&self.store, core => core.replay_layered_parent_trial_balance(
            &self.purposes(), capability, certificate, parent,
        ))
    }

    /// Reconcile a parent source replayed against its native book, checking
    /// full unit identity for all nonzero parent and adjustment-layer rows.
    pub fn reconcile_book_to_book_from_parent(
        &self,
        capability: &fa_policy::Capability,
        parent: &crate::consolidation::ReplayedParentTrialBalance,
        period: Option<&str>,
        as_of: Option<fa_time::DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::BookToBookReconciliation> {
        with_store!(&self.store, core => core.reconcile_book_to_book_from_parent(
            &self.purposes(), capability, parent, period, as_of, known_at,
        ))
    }

    /// Arithmetic bridge over caller-supplied parent stock rows. This legacy
    /// helper does not authenticate their source or unit definitions; use
    /// [`Self::reconcile_book_to_book_from_parent`] for native source replay.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_book_to_book(
        &self,
        capability: &fa_policy::Capability,
        parent_book_id: fa_model::Id128,
        parent_known_at: CommitSeq,
        parent_tb: &fa_registers::TrialBalance,
        period: Option<&str>,
        as_of: Option<fa_time::DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::BookToBookReconciliation> {
        with_store!(&self.store, core => core.reconcile_book_to_book(
            &self.purposes(),
            capability,
            parent_book_id,
            parent_known_at,
            parent_tb,
            period,
            as_of,
            known_at,
        ))
    }

    /// Check active holds and retention floors for a candidate cut without publishing.
    pub fn evaluate_retention_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.evaluate_retention_cut(
            &self.purposes(), capability, subject, cut_at_seq, cut_at_day,
        ))
    }

    /// Request a retention cut, subject to active holds, floors and substrate support.
    pub fn retention_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.retention_cut(
            &self.purposes(), capability, subject, cut_at_seq, cut_at_day,
        ))
    }

    /// Check that a register checkpoint cadence does not exceed any active
    /// retention floor in this book (plan §8.5, bead fa-9xf9).
    pub fn check_checkpoint_cadence(
        &self,
        capability: &fa_policy::Capability,
        cadence_commits: u64,
        cadence_days: Option<u32>,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.check_checkpoint_cadence(
            &scope.purposes, cadence_commits, cadence_days,
        ))
    }

    /// Derive and record the redacted view of `oid` under the contract
    /// governing its kind (plan §9.6); the capability holds `privileged`.
    pub fn derive_redacted_view(
        &mut self,
        capability: &fa_journal::Capability,
        oid: &fa_model::Oid,
    ) -> Outcome<fa_journal::ViewDerived> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_redacted_view(
            &purposes, capability, oid,
        )))
    }

    /// Every document the book holds at `known_at`, as public metadata
    /// (plan §9.6, Doctrine 8); never the bytes.
    pub fn documents(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_journal::evidence::DocumentSummary>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.documents(&scope.purposes, Some(seq)))
    }

    /// The legal holds active on `subject`, ascending.
    pub fn legal_holds_on(
        &self,
        capability: &fa_policy::Capability,
        subject: VId,
    ) -> Outcome<Vec<VId>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.legal_holds_on(&scope.purposes, subject))?,
        ))
    }

    /// Record a `Reviewed` attestation over the document at `document`
    /// (plan §9.3) by the capability's holder, who must hold `approve` and
    /// must not have uploaded it; a self-sourced document then counts toward
    /// the evidence minimum of entries posted after it.
    pub fn record_review(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        against: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_review(
            &purposes, capability, document, against,
        )))
    }

    /// Record a `Confirmed` attestation over the confirmation response at
    /// `document` (plan §11.12, AS 2310): what `by_party` confirmed, as the
    /// capability's holder (holding `produce`) states it.
    pub fn record_confirmation(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        by_party: VId,
        balance: fa_money::Amount,
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_confirmation(
            &purposes, capability, document, by_party, balance, as_of,
        )))
    }

    /// Record management's `Represented` attestation over the representation
    /// letter at `document` (plan §11.12, AS 2805) by the capability's holder,
    /// who holds `approve`.
    pub fn record_representation(
        &mut self,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        claims: &[String],
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_representation(
            &purposes, capability, document, claims, as_of,
        )))
    }

    /// Record the preparer's `ManualAssertion` over `proposal` (plan §9.2):
    /// no document exists, for a registered `reason_code`, as `statement`
    /// says (sealed under the book key with fresh entropy). Posting that
    /// exact proposal then meets the minimum where its class admits one.
    pub fn record_manual_assertion(
        &mut self,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_manual_assertion(
            &purposes, capability, proposal, reason_code, statement,
        )))
    }

    /// Everything that would refuse [`Book::record_manual_assertion`] over
    /// `intent`'s proposal, or the plan that then rests on it; nothing is
    /// recorded.
    pub fn rehearse_manual_assertion(
        &mut self,
        capability: &fa_journal::Capability,
        intent: fa_intents::PostIntent,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<()> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rehearse_manual_assertion(
            &purposes, capability, intent, reason_code, statement,
        )))
    }

    /// `AttachEvidence` (plan §9.2; bead fa-81lu): record `supplement`
    /// against its committed entry, which never changes. The kernel admits
    /// `post` before any read and witnesses the entry's digest.
    pub fn attach_evidence(
        &mut self,
        capability: &fa_journal::Capability,
        supplement: &fa_journal::evidence::SupplementalEvidence,
    ) -> Outcome<fa_journal::evidence::EvidenceAttached> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.attach_evidence(
            &purposes, capability, supplement,
        )))
    }

    /// Evaluate a lawful erasure request for `subject` (plan §8.5): admits
    /// `erase` before any read, checks capability currency and revocation,
    /// refuses active legal holds (`FA-REF-117`), and otherwise returns the
    /// registered interim absence (`FA-REF-088`).
    pub fn erasure_cut(
        &self,
        capability: &fa_journal::Capability,
        subject: VId,
    ) -> Result<Refusal, BookError> {
        with_store!(&self.store, core => core.erasure_cut(&self.purposes(), capability, subject))
    }

    /// Evaluate a `RegisterEquals` balance assertion for `key` at `known_at`
    /// (head when `None`; plan §9.4). Admits whole-book `Read` at `known_at`
    /// or current trunk `Reconcile` authority covering `known_at`.
    pub fn evaluate_register_equals(
        &self,
        capability: &fa_policy::Capability,
        key: &fa_registers::EntityCellKey,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::RegisterEquals> {
        let purposes = match self.admit_evaluation(capability, known_at)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.evaluate_register_equals(&purposes, key, known_at))?,
        ))
    }

    /// Evaluate the balance of `account` in `unit` for `entity` at the end of
    /// `period`'s last day, as known at `known_at` (head when `None`; plan
    /// §9.4): the net `fa tb --period` shows. Admitted as
    /// [`Self::evaluate_register_equals`] is.
    pub fn evaluate_closing_balance(
        &self,
        capability: &fa_policy::Capability,
        account: VId,
        unit: fa_money::UnitId,
        entity: Option<&str>,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::attestation::ClosingBalanceClaim> {
        let purposes = match self.admit_evaluation(capability, known_at)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.evaluate_closing_balance(&purposes, account, unit, entity, period, known_at))?,
        ))
    }

    /// Whole-book `Read` at `known_at`, or current trunk `Reconcile`
    /// authority covering it.
    fn admit_evaluation(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fgdb_types::PurposeContexts> {
        let (read_refusal, reader) =
            match self.read_scope_in(&self.root, capability.holder(), capability)? {
                Ok(scope) => match scope.admit_whole_book(known_at)? {
                    Ok(_) => return Ok(Ok(scope.purposes)),
                    Err(refusal) => (refusal, true),
                },
                Err(refusal) => (refusal, false),
            };
        Ok(
            match self.admit_reconcile_whole_book(capability, known_at)? {
                Ok(purposes) => Ok(purposes),
                Err(reconcile_refusal)
                    if !reader
                        && fa_journal::attestation::admit_reconciler(
                            capability,
                            self.context().book_id,
                        )
                        .is_ok() =>
                {
                    Err(reconcile_refusal)
                }
                Err(_) => Err(read_refusal),
            },
        )
    }

    fn admit_reconcile_whole_book(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fgdb_types::PurposeContexts> {
        if let Err(refusal) =
            fa_journal::attestation::admit_reconciler(capability, self.context().book_id)
        {
            return Ok(Err(refusal));
        }
        let mut reach = fa_policy::Reach::whole_book(true);
        if let Some(seq) = known_at {
            reach.observes = fa_policy::Observes::At(seq);
        }
        if let Err(denial) = fa_policy::reach(capability, &reach, None) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        match self.admit_current(capability)? {
            Ok(()) => Ok(Ok(self.purposes())),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Record `claim` as an immutable `RegisterEquals` attestation resting on
    /// `evidence` (plan §9.4).
    pub fn record_register_equals(
        &mut self,
        capability: &fa_journal::Capability,
        claim: &fa_registers::RegisterEquals,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_register_equals(
            &purposes, capability, claim, evidence,
        )))
    }

    /// Record `claim` as an immutable `ClosingBalance` attestation resting on
    /// `evidence` (plan §9.4).
    pub fn record_closing_balance(
        &mut self,
        capability: &fa_journal::Capability,
        claim: &fa_journal::attestation::ClosingBalanceClaim,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_closing_balance(
            &purposes, capability, claim, evidence,
        )))
    }

    /// The `ClosingBalance` or `RegisterEquals` attestation at `vid`, and
    /// whether it is what the journal folds to at the claim's own sequence
    /// (plan §9.4). Admits whole-book `Read` or current trunk `Reconcile`
    /// authority.
    pub fn assertion_holds(
        &self,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<fa_registers::assertion::CheckedAssertion>> {
        let purposes = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope.purposes,
            Err(read_refusal) => match self.admit_reconcile_whole_book(capability, None)? {
                Ok(purposes) => purposes,
                Err(reconcile_refusal) => {
                    if fa_journal::attestation::admit_reconciler(capability, self.context().book_id)
                        .is_ok()
                    {
                        return Ok(Err(reconcile_refusal));
                    }
                    return Ok(Err(read_refusal));
                }
            },
        };
        Ok(Ok(
            with_store!(&self.store, core => core.assertion_holds(&purposes, vid))?,
        ))
    }
}
