use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_model::Entry;
use fa_registers::{Fold, Verification};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{AsyncBook, signer};
use crate::book::{BookError, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Keep the session intake path bound to this book's private blob store.
    /// Sibling facade modules must not accept a caller-selected store or fall
    /// back to the legacy owner-only intake when an upload exceeds inline size.
    pub(crate) async fn upload_in_configured_store(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::upload::upload_document_in_store(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            request,
        )
        .await?)
    }

    pub(crate) async fn upload_verified_in_configured_store(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
        proof: &fa_journal::DocumentProvenanceProof,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::upload::upload_verified_document_in_store(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            request,
            proof,
            &crate::book::PRINCIPAL_SIGNATURES,
        )
        .await?)
    }

    pub async fn add_document_by_reference(
        &mut self,
        cx: &PurposeContexts,
        reference: &fa_journal::ExternalDocumentReference,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(
            fa_journal::add_document_by_reference(&mut self.db, cx, &self.context, reference)
                .await?,
        )
    }

    pub async fn add_document(
        &mut self,
        cx: &PurposeContexts,
        doc: &fa_journal::Document,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let inline_bound = fa_journal::evidence::inline_document_bound(
            &fa_registry::evidence_policy::EvidencePolicy::embedded()?,
        );
        Ok(
            if u64::try_from(doc.bytes.len()).unwrap_or(u64::MAX) > inline_bound {
                fa_journal::add_document_external(&mut self.db, cx, &self.context, &self.blobs, doc)
                    .await?
            } else {
                fa_journal::add_document(&mut self.db, cx, &self.context, doc).await?
            },
        )
    }

    /// Import a mixed-size evidence batch through this book's configured
    /// private blob store. All document records, custody receipts and the run
    /// entry publish together, after external bytes are durable. Callers do
    /// not select a store or gain authority by choosing larger documents.
    /// An exact retry returns the original receipt; failed or cancelled
    /// imports can leave unreferenced blobs, never a partial recorded run.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_run(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        source: fa_model::IntakeSource,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
        documents: Vec<fa_journal::Document>,
    ) -> Outcome<fa_journal::ImportRecorded> {
        let req = fa_journal::ImportRequest {
            principal: capability.holder(),
            source,
            idempotency_key: idempotency_key.to_vec(),
            effective_date,
            description: self.seal_text(cx, description)?,
            documents,
        };
        Ok(fa_journal::import::import_run_in_store(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            req,
        )
        .await?)
    }

    pub fn read_run(
        &self,
        cx: &PurposeContexts,
        run: VId,
    ) -> Result<Option<fa_journal::RunReceipt>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::import::read_run(db, run)?))
    }

    pub async fn transfer_custody(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        to: VId,
    ) -> Outcome<fa_journal::CustodyMoved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::transfer_custody(
            &mut self.db,
            cx,
            &self.context,
            capability,
            *document,
            capability.holder(),
            to,
        )
        .await?)
    }

    pub fn custody_chain(
        &self,
        cx: &PurposeContexts,
        document: &fa_model::Oid,
    ) -> Result<Vec<(fa_journal::CustodyEvent, CommitSeq)>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::custody_chain(db, document)?))
    }

    /// Place a legal hold under the caller's commit context and authority.
    #[allow(clippy::too_many_arguments)]
    pub async fn place_legal_hold(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        reach: fa_journal::HoldReach,
        authority: &fa_model::Oid,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::LegalHoldPlaced> {
        let description = self.seal_text(cx, description)?;
        let request = fa_journal::LegalHoldRequest {
            principal: capability.holder(),
            reach,
            authority: *authority,
            effective_date,
            idempotency_key: idempotency_key.to_vec(),
            description,
        };
        Ok(
            fa_journal::place_legal_hold(&mut self.db, cx, &self.context, capability, request)
                .await?,
        )
    }

    /// Plan a release without committing; approvals bind the returned plan.
    pub fn plan_legal_hold_release(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        hold: VId,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ReleasePlan> {
        let description = self.seal_text(cx, &format!("release of legal hold {:032x}", hold.0))?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_release(
                db,
                book,
                capability,
                hold,
                principal,
                effective_date,
                idempotency_key,
                description,
            )?)
        })
    }

    /// Compute the approval digest without observing storage.
    pub fn legal_hold_release_digest(
        &self,
        plan: &fa_journal::ReleasePlan,
    ) -> Result<[u8; 32], BookError> {
        Ok(plan.proposal_digest(&self.context)?)
    }

    /// Commit exactly the approved release under the caller's context.
    pub async fn release_legal_hold(
        &mut self,
        cx: &PurposeContexts,
        plan: &fa_journal::ReleasePlan,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<fa_journal::LegalHoldReleased> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::release_legal_hold(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    pub fn legal_hold(
        &self,
        cx: &PurposeContexts,
        hold: VId,
    ) -> Result<Option<fa_journal::LegalHold>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::read_legal_hold(db, book.book_id, hold)?)
        })
    }

    /// Build the replayable investigator workpaper for a party-scoped legal
    /// hold, separating reach rule, observed opaque facts + durable `AccessEvent`
    /// trail, and optional investigator interpretation (bead fa-newk).
    pub fn party_hold_workpaper(
        &self,
        cx: &PurposeContexts,
        spec: &crate::PartyHoldWorkpaperSpec,
    ) -> Outcome<crate::PartyHoldWorkpaper> {
        self.query(cx, |db, book| {
            crate::party_hold_workpaper::build_party_hold_workpaper(db, book, spec)
        })
    }

    pub fn legal_holds_on(
        &self,
        cx: &PurposeContexts,
        subject: VId,
    ) -> Result<Vec<VId>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::active_legal_holds(db, book.book_id, subject)?)
        })
    }

    /// Build the sealed `PolicyControl` proposal that activates `policy`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`AsyncBook::activate_retention_policy`].
    pub fn prepare_retention_activation(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        policy: &fa_journal::RetentionPolicy,
        idempotency_key: &[u8],
        description: &str,
    ) -> Result<fa_model::EntryPayload, BookError> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::retention_activation_proposal(
            &self.context,
            principal,
            policy,
            idempotency_key,
            description,
        )?)
    }

    /// Activate a [`fa_journal::RetentionPolicy`] with dual control (plan §8.5, §14.3).
    pub async fn activate_retention_policy(
        &mut self,
        cx: &PurposeContexts,
        req: fa_journal::RetentionActivationRequest,
    ) -> Outcome<fa_journal::RetentionPolicyActivated> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::activate_retention_policy(&mut self.db, cx, &self.context, req).await?)
    }

    /// Read all active [`fa_journal::RetentionPolicy`] objects recorded in this book.
    pub fn active_retention_policies(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::ActiveRetentionPolicy>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::active_retention_policies(db, book.book_id)?)
        })
    }

    /// Build the sealed `PolicyControl` proposal that activates `record`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`AsyncBook::activate_external_evidence_policy`].
    pub fn prepare_external_evidence_policy_activation(
        &self,
        cx: &PurposeContexts,
        preparer: VId,
        record: &fa_journal::ExternalEvidencePolicyRecord,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Result<fa_model::EntryPayload, BookError> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::external_evidence_policy_proposal(
            &self.context,
            preparer,
            record,
            effective_date,
            idempotency_key,
            description,
        )?)
    }

    /// Activate an attested book-level [`fa_journal::ExternalEvidencePolicyRecord`]
    /// under dual Human control (plan §9.2; `FA-INV-05.by-reference-downgrade`).
    pub async fn activate_external_evidence_policy(
        &mut self,
        cx: &PurposeContexts,
        req: fa_journal::ExternalEvidencePolicyActivationRequest,
    ) -> Outcome<fa_journal::ExternalEvidencePolicyActivated> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(
            fa_journal::activate_external_evidence_policy(&mut self.db, cx, &self.context, req)
                .await?,
        )
    }

    /// Read the active attested external evidence policy at the current frontier
    /// (`None` means the default `RetainCanonicalBytes` posture).
    pub fn external_evidence_policy(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Option<fa_journal::ActiveExternalEvidencePolicy>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::external_evidence_policy(db, book)?)
        })
    }

    /// Read the active attested external evidence policy as of historical `at`.
    pub fn external_evidence_policy_at(
        &self,
        cx: &PurposeContexts,
        at: CommitSeq,
    ) -> Result<Option<fa_journal::ActiveExternalEvidencePolicy>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::external_evidence_policy_at(db, book, at)?)
        })
    }

    /// Doctrine-8 capability-admitted read of the active attested external
    /// evidence policy as of historical `at` (admitting `Observes::At(at)`
    /// before reading and refusing beyond-head coordinates with `FA-REF-103`).
    pub fn external_evidence_policy_at_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<Option<fa_journal::ActiveExternalEvidencePolicy>> {
        let mut reach = fa_policy::Reach::whole_book(true);
        reach.observes = fa_policy::Observes::At(at);
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            let head = match fa_journal::policy::current_at(db, book, capability)? {
                Ok(current) => current.at(),
                Err(refusal) => return Ok(Err(refusal)),
            };
            if at > head {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::COORDINATE,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "recorded sequence {} is beyond the book's current head {}",
                        at.0, head.0
                    ),
                    "plan §7.1 (known-at cannot exceed the book's committed frontier)",
                    format!("select --as-known-at <= {}", head.0),
                )));
            }
            Ok(Ok(fa_journal::external_evidence_policy_at(db, book, at)?))
        })
    }

    /// Verify all retention policies recorded in this book against their
    /// `PolicyControl` entries, canonical policy bodies, and authority documents.
    /// Calibrate a registered Lantern procedure's threshold parameter on clean
    /// nonconformity scores and labeled evaluation items under this book's
    /// current security policy epoch (plan §11.9, bead fa-4psc), returning a
    /// replay-verified [`fa_lantern::DetectorThresholdCard`].
    #[allow(clippy::too_many_arguments)]
    pub fn calibrate_procedure_threshold(
        &self,
        cx: &PurposeContexts,
        procedure_id: &str,
        parameter_name: &str,
        clean_calibration_scores: &[i128],
        labeled_eval_items: &[(i128, bool)],
        candidate_thresholds: &[i128],
        target_alpha_bps: u32,
        delta_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Result<fa_lantern::DetectorThresholdCard, BookError> {
        self.query(cx, |db, book| {
            let epoch = fa_journal::policy::security_policy_epoch(db)?;
            let policy_oid = fa_policy::Steward::embedded()
                .map_err(|e| KernelError::Corrupt(e.to_string()))?
                .policy_oid;
            let enforced_policy_epoch = fa_model::domain_digest(
                b"fa:lantern:policy-epoch:v1",
                &[&policy_oid, &epoch.to_le_bytes()],
            );
            let subject = VId(u128::from_le_bytes(book.book_id.0));
            let card = fa_lantern::calibrate_detector_threshold(
                procedure_id,
                parameter_name,
                clean_calibration_scores,
                labeled_eval_items,
                candidate_thresholds,
                target_alpha_bps,
                delta_bps,
                Some(requested_policy_epoch.unwrap_or(enforced_policy_epoch)),
                enforced_policy_epoch,
                subject,
            )?;
            let replayed = card
                .decision_card
                .verify_replay(enforced_policy_epoch)
                .map_err(|e| KernelError::Corrupt(format!("decision card replay drift: {e:?}")))?;
            if replayed != card.decision_card_digest {
                return Err(KernelError::Corrupt(
                    "calibrated decision card digest differed on replay".into(),
                )
                .into());
            }
            Ok(card)
        })
    }

    /// Run exact integer e-BH FDR control across a multi-procedure Lantern
    /// findings set under this book's current security policy epoch
    /// (plan §11.10, bead fa-4psc), returning a replay-verified
    /// [`fa_lantern::EbhFindingsCard`] with conservative e-Bonferroni fallback.
    pub fn calibrate_findings_ebh(
        &self,
        cx: &PurposeContexts,
        hypotheses: &[fa_lantern::EbhFindingInput],
        target_fdr_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Result<fa_lantern::EbhFindingsCard, BookError> {
        self.query(cx, |db, book| {
            let epoch = fa_journal::policy::security_policy_epoch(db)?;
            let policy_oid = fa_policy::Steward::embedded()
                .map_err(|e| KernelError::Corrupt(e.to_string()))?
                .policy_oid;
            let enforced_policy_epoch = fa_model::domain_digest(
                b"fa:lantern:policy-epoch:v1",
                &[&policy_oid, &epoch.to_le_bytes()],
            );
            let subject = VId(u128::from_le_bytes(book.book_id.0));
            let card = fa_lantern::calibrate_findings_ebh(
                hypotheses,
                target_fdr_bps,
                Some(requested_policy_epoch.unwrap_or(enforced_policy_epoch)),
                enforced_policy_epoch,
                subject,
            )?;
            let replayed = card
                .decision_card
                .verify_replay(enforced_policy_epoch)
                .map_err(|e| KernelError::Corrupt(format!("e-BH card replay drift: {e:?}")))?;
            if replayed != card.decision_card_digest {
                return Err(KernelError::Corrupt(
                    "calibrated e-BH decision card digest differed on replay".into(),
                )
                .into());
            }
            Ok(card)
        })
    }

    pub fn verify_retention_policies(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::RetentionVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::verify_retention_policies(db, book.book_id)?)
        })
    }

    /// Check active holds and retention floors for a candidate cut without publishing.
    pub fn evaluate_retention_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::retention::evaluate_retention_cut(
                db, book, capability, subject, cut_at_seq, cut_at_day,
            )?)
        })
    }

    /// Request a retention cut, subject to active holds, floors and substrate support.
    pub fn retention_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::retention_cut(
                db, book, capability, subject, cut_at_seq, cut_at_day,
            )?)
        })
    }

    /// Check that a register checkpoint cadence does not exceed any active
    /// retention floor in this book (plan §8.5, bead fa-9xf9).
    pub fn check_checkpoint_cadence(
        &self,
        cx: &PurposeContexts,
        cadence_commits: u64,
        cadence_days: Option<u32>,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        self.query(cx, |db, book| {
            let verified = fa_journal::verify_retention_policies(db, book.book_id)?;
            if !verified.drifts.is_empty() {
                return Err(KernelError::Corrupt(format!(
                    "retention policy drift prevents cadence check: {}",
                    verified.drifts.join("; ")
                ))
                .into());
            }
            Ok(fa_journal::check_checkpoint_cadence(
                &verified.active_policies,
                cadence_commits,
                cadence_days,
            )
            .map(|()| verified.active_policies))
        })
    }

    pub async fn record_review(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        against: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_review(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            against,
        )
        .await?)
    }

    /// Record a `Confirmed` attestation over the confirmation response
    /// `document` by the capability's holder (plan §11.12, AS 2310).
    pub async fn record_confirmation(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        by_party: VId,
        balance: fa_money::Amount,
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_confirmation(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            by_party,
            balance,
            as_of,
        )
        .await?)
    }

    /// Record management's `Represented` attestation over the representation
    /// letter `document` by the capability's holder (plan §11.12, AS 2805);
    /// each claim is sealed under the book key with fresh entropy.
    pub async fn record_representation(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        claims: &[String],
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let claims = claims
            .iter()
            .map(|claim| self.seal_text(cx, claim))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(fa_journal::record_representation(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            claims,
            as_of,
        )
        .await?)
    }

    pub async fn record_manual_assertion(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<fa_journal::Attested> {
        let statement = self.seal_text(cx, statement)?;
        Ok(fa_journal::record_manual_assertion(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            proposal,
            reason_code,
            statement,
        )
        .await?)
    }

    /// Everything that would refuse the preparer's ManualAssertion over
    /// `intent`'s proposal, or the plan that then rests on it; nothing is
    /// recorded.
    pub async fn rehearse_manual_assertion(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        intent: fa_intents::PostIntent,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<()> {
        let statement = self.seal_text(cx, statement)?;
        Ok(fa_journal::rehearse_manual_assertion(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            signer(&self.principal_key),
            intent,
            reason_code,
            statement,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// `AttachEvidence` (plan §9.2): documents that support a committed
    /// entry, recorded after it as one SupplementalEvidence.
    pub async fn attach_evidence(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        supplement: &fa_journal::evidence::SupplementalEvidence,
    ) -> Outcome<fa_journal::evidence::EvidenceAttached> {
        Ok(fa_journal::evidence::attach_evidence(
            &mut self.db,
            cx,
            &self.context,
            capability,
            supplement,
        )
        .await?)
    }

    pub fn erasure_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
    ) -> Result<fa_journal::Refusal, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::evidence::erasure_cut(
                db, book, capability, subject,
            )?)
        })
    }

    pub fn evaluate_register_equals(
        &self,
        cx: &PurposeContexts,
        key: &fa_registers::EntityCellKey,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_registers::RegisterEquals, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::register_equals(db, book, key, known_at)?)
        })
    }

    /// The balance of `account` in `unit` for `entity` at the end of
    /// `period`'s last day, as known at `known_at` (head when `None`).
    pub fn evaluate_closing_balance(
        &self,
        cx: &PurposeContexts,
        account: VId,
        unit: fa_money::UnitId,
        entity: Option<&str>,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::attestation::ClosingBalanceClaim, BookError> {
        self.query(cx, |db, book| {
            let at = fa_registers::resolve_known_at(db, known_at)?;
            let day = fa_registers::period_last_day(db, book, period, at)?;
            Ok(fa_registers::closing_balance(
                db,
                book,
                account,
                unit,
                entity,
                day,
                Some(at),
            )?)
        })
    }

    pub async fn record_closing_balance(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        claim: &fa_journal::attestation::ClosingBalanceClaim,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_registers::assertion::record_closing_balance(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            claim,
            evidence,
        )
        .await?)
    }

    pub async fn record_register_equals(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        claim: &fa_registers::RegisterEquals,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_registers::assertion::record_register_equals(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            claim,
            evidence,
        )
        .await?)
    }

    pub fn assertion_holds(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Option<fa_registers::assertion::CheckedAssertion>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::assertion::assertion_holds(db, book, vid)?)
        })
    }

    pub fn read_entry(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Option<(Entry, CommitSeq)>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::post::read_entry(db, vid)?))
    }

    /// Read one explicitly named trunk entry as a posting target under current
    /// `Post` authority. Metadata scope (`entry_in_scope_by_metadata`) is
    /// verified inside an explicitly aborted transaction before the payload is
    /// decoded; absent, non-entry, and out-of-scope targets all return `None`.
    pub fn read_posting_target(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<Entry>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::scope(capability, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(capability, fa_policy::Op::Post, "reading a posting target")
            })
            .and_then(|()| fa_policy::admit::reach_recorded(capability, fa_policy::Observes::Head))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if capability.branch().is_some() {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "branch",
                    value: "branch-confined capability cannot observe trunk posting targets".into(),
                },
            )));
        }
        query.with_restriction(|| {
            let current = match fa_journal::policy::current_at(&self.db, &self.context, capability)?
            {
                Ok(current) => current,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let scope = fa_journal::policy::account_scope(&self.db, &self.context, &current)?;
            let txn = self.db.begin(&cx.txn()).map_err(KernelError::from)?;
            let admitted = fa_journal::policy::entry_in_scope_by_metadata(
                &txn,
                &self.db,
                &self.context,
                capability,
                scope.as_ref(),
                vid,
            );
            txn.abort();
            if !admitted? {
                return Ok(Ok(None));
            }
            let Some((entry, _)) = fa_journal::post::read_entry(&self.db, vid)? else {
                return Ok(Ok(None));
            };
            if entry.proposal.book_id != self.context.book_id
                || entry.proposal.branch_id != fa_model::Id128::TRUNK
            {
                return Ok(Ok(None));
            }
            Ok(Ok(Some(entry)))
        })
    }

    /// Resolve the `(target_vid, reverse_on)` schedule dates for the minted
    /// targets of an authenticated opening [`fa_journal::TransitionPlan`].
    /// Requires current `Close` authority matching the plan's recorded opening
    /// `capability_commitment`, authenticates the plan against this book, and
    /// returns only schedule dates without disclosing monetary entry payloads.
    pub fn opening_preview_schedule_dates(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        plan: &fa_journal::TransitionPlan,
    ) -> Outcome<Vec<(VId, DateDay)>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::scope(capability, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Close,
                    "reading scheduled opening effects",
                )
            })
            .and_then(|()| fa_policy::admit::reach_recorded(capability, fa_policy::Observes::Head))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if capability.branch().is_some() {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "branch",
                    value: "branch-confined capability cannot inspect trunk period opening effects"
                        .into(),
                },
            )));
        }
        query.with_restriction(|| {
            if let Err(refusal) =
                fa_journal::policy::current_at(&self.db, &self.context, capability)?
            {
                return Ok(Err(refusal));
            }
            if let Err(refusal) = plan.proposal_digest(&self.context)? {
                return Ok(Err(refusal));
            }
            let Some(effects) = &plan.opening_effects else {
                return Ok(Ok(Vec::new()));
            };
            let commitment = capability.commitment().map_err(|e| {
                BookError::Kernel(KernelError::Corrupt(format!(
                    "opening-plan capability commitment: {e}"
                )))
            })?;
            if effects.capability_commitment != commitment {
                return Ok(Err(fa_journal::policy::refusal(
                    &fa_policy::Denial::OutOfScope {
                        caveat: "capability",
                        value: "opening effects belong to a different capability commitment".into(),
                    },
                )));
            }
            let mut out = Vec::with_capacity(effects.minted.len());
            for (target, _) in &effects.minted {
                let Some((entry, _)) = fa_journal::post::read_entry(&self.db, target.vid)? else {
                    return Err(BookError::Kernel(KernelError::Corrupt(
                        "prepared reversal target is missing".into(),
                    )));
                };
                if entry.entry_digest != target.entry_digest {
                    return Err(BookError::Kernel(KernelError::Corrupt(
                        "prepared reversal target digest changed".into(),
                    )));
                }
                let (reverse_on, _) = fa_journal::schedule::auto_reverse(&entry.proposal)
                    .map_err(KernelError::Corrupt)?
                    .ok_or_else(|| {
                        BookError::Kernel(KernelError::Corrupt(
                            "prepared reversal target has no schedule".into(),
                        ))
                    })?;
                out.push((target.vid, reverse_on));
            }
            Ok(Ok(out))
        })
    }

    /// Read the immutable `(entry_digest, recorded_at)` metadata of a recorded
    /// period-control entry returned by [`fa_journal::Transitioned`]. Requires
    /// current `Close` (or `Reopen` for `PeriodTransition::Reopen`) authority on
    /// trunk and verifies the target is a `PeriodControl` entry for this book
    /// and period before returning its digest and commit sequence.
    pub fn period_control_record(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        transition: fa_time::PeriodTransition,
        transitioned: &fa_journal::Transitioned,
    ) -> Outcome<([u8; 32], CommitSeq)> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let required_op = match transition {
            fa_time::PeriodTransition::Reopen { .. } => fa_policy::Op::Reopen,
            _ => fa_policy::Op::Close,
        };
        let reached = [transitioned.period.as_str()];
        let through = fa_journal::policy::calendar_period(&self.context, &transitioned.period)
            .map(|period| period.last_day());
        if let Err(denial) = fa_policy::admit_preparation(
            capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: required_op,
                book: self.context.book_id,
                legs: &[],
            },
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: fa_policy::Observes::Head,
                periods: Some(&reached),
                through,
                accounts: None,
            },
            None,
            Some(fa_model::EntryClass::PERIOD_CONTROL),
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        query.with_restriction(|| {
            if let Err(refusal) =
                fa_journal::policy::current_at(&self.db, &self.context, capability)?
            {
                return Ok(Err(refusal));
            }
            let Some((entry, recorded_at)) =
                fa_journal::post::read_entry(&self.db, transitioned.control_entry)?
            else {
                return Err(BookError::Kernel(KernelError::Corrupt(
                    "a recorded period control entry is absent".into(),
                )));
            };
            if entry.proposal.book_id != self.context.book_id
                || entry.proposal.class != fa_model::EntryClass::PERIOD_CONTROL
                || entry
                    .proposal
                    .effective_period
                    .as_ref()
                    .map(|p| p.code.as_str())
                    != Some(transitioned.period.as_str())
            {
                return Err(BookError::Kernel(KernelError::Corrupt(
                    "a recorded period control entry does not match its period".into(),
                )));
            }
            Ok(Ok((entry.entry_digest, recorded_at)))
        })
    }

    /// Read one complete entry at HEAD under current, holder-bound authority.
    /// Account, period, effective-date and class caveats are checked against
    /// its projected footprint before its payload is read. An entry outside
    /// that footprint is indistinguishable from an absent entry. This grants
    /// neither a wider report read nor access to a referenced document.
    /// Historical and draft-confined capabilities cannot select this HEAD read.
    pub fn read_entry_scoped_at_head(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::policy::read_entry_scoped_at_head(
                &mut self.db,
                cx,
                &self.context,
                principal,
                capability,
                vid,
            )?)
        })
    }

    /// Recover one visible monetary entry by its original posting namespace and
    /// key, including corrections whose entry identity derives from their target.
    pub fn lookup_posted_entry_at_head(
        &mut self,
        cx: &PurposeContexts,
        reader: VId,
        capability: &fa_policy::Capability,
        posting_principal: VId,
        key: &[u8],
    ) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::policy::lookup_posted_entry_at_head(
                &mut self.db,
                cx,
                &self.context,
                reader,
                capability,
                posting_principal,
                key,
            )?)
        })
    }

    pub fn superseded_by(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Vec<fa_model::Supersession>, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::superseded_by(db, book, vid)?))
    }

    pub fn explain_entry_evidence(
        &self,
        cx: &PurposeContexts,
        entry_vid: VId,
    ) -> Result<Option<fa_journal::EvidenceExplanation>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::explain_entry_evidence(db, book, entry_vid)?)
        })
    }

    pub fn explain_entry_lineage(
        &self,
        cx: &PurposeContexts,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::LineageReport>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::explain_entry_lineage(
                db, book, entry_vid, known_at,
            )?)
        })
    }

    pub fn periods(&self, cx: &PurposeContexts) -> Result<Vec<PeriodRow>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::genesis::list_periods(db)?))
    }

    pub fn period_transitions(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
    ) -> Result<Vec<fa_journal::PeriodTransitionRecord>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::period_transitions(db, book, period_code)?)
        })
    }

    /// Where `AS ORIGINALLY REPORTED` pins `period_code`'s reads (plan §7.4).
    pub fn originally_reported(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
    ) -> Outcome<fa_journal::OriginallyReported> {
        self.query(cx, |db, book| {
            Ok(fa_journal::originally_reported(db, book, period_code)?)
        })
    }

    pub fn accounts(&self, cx: &PurposeContexts) -> Result<Vec<AccountRow>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::genesis::list_accounts(db)?))
    }

    /// The journaled chart at one recorded prefix (plan §4.3). Authority
    /// remains current even when the chart observation is pinned to history.
    pub fn chart_at(
        &self,
        cx: &PurposeContexts,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ChartSnapshot> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
            {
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
            if known_at > db.frontier().map_err(KernelError::from)? {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "chart history cannot select a future recorded sequence",
                    "plan §4.3 (journaled chart history)",
                    "select an existing recorded sequence",
                )));
            }
            Ok(Ok(fa_journal::chart::read_at(db, book, known_at)?))
        })
    }

    /// Accounts from one recorded chart prefix, sorted by code, under the
    /// authority [`Self::chart_at`] judges.
    pub fn accounts_at(
        &self,
        cx: &PurposeContexts,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<AccountRow>> {
        Ok(self.chart_at(cx, known_at, capability)?.map(|chart| {
            let mut accounts: Vec<_> = chart.accounts().values().cloned().collect();
            accounts.sort_by(|left, right| left.code.cmp(&right.code));
            accounts
        }))
    }

    pub fn fold_period(&self, cx: &PurposeContexts, period: &str) -> Result<Fold, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::fold_period(db, book, period)?)
        })
    }

    pub(crate) fn admit_register_maintenance(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        // These checks use only the presented capability and in-memory book
        // identity. A missing op or narrow scope observes no stored state.
        let admitted = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(capability, fa_policy::Op::Maintain, "maintaining registers")
            })
            .and_then(|()| {
                fa_policy::require(capability, fa_policy::Op::Verify, "maintaining registers")
            })
            .and_then(|()| {
                fa_policy::admit(
                    capability,
                    &fa_policy::Intent {
                        principal,
                        trunk: true,
                        op: fa_policy::Op::Maintain,
                        book: self.context.book_id,
                        legs: &[],
                    },
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
            .and_then(|()| fa_policy::admit_direct_write(capability));
        if let Err(denial) = admitted {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::admit_reads(db, book, principal, capability)?.map(|_| ()))
        })
    }

    pub fn fold_periods(
        &self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<Vec<Fold>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::fold_periods_at(db, book, periods, None)?)
        })
    }

    pub async fn materialize_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<(Fold, CommitSeq)> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let fold = self.fold_period(cx, period)?;
        let seq = fa_registers::materialize(&mut self.db, cx, &self.context, &fold).await?;
        Ok(Ok((fold, seq)))
    }

    /// [`AsyncBook::materialize_registers`] for each of `periods`, in order,
    /// from one read of the book where that is exact (fa-rbs3); the results
    /// stop after the first error.
    pub async fn materialize_registers_each(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
    ) -> Outcome<Vec<Result<(Fold, CommitSeq), BookError>>> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::materialize_periods(
            &mut self.db,
            cx,
            &self.context,
            periods,
        )
        .await
        .into_iter()
        .map(|result| result.map_err(BookError::from))
        .collect()))
    }

    pub fn verify_registers(
        &self,
        cx: &PurposeContexts,
        period: &str,
    ) -> Result<Verification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_period_with_context(
                db,
                &cx.query(),
                book,
                period,
            )?)
        })
    }

    /// Load the retained commits back to the shortest journal prefix that
    /// verifying `periods` refolds, so that one read of the journal answers
    /// for all of them. The caller has admitted a whole-book read. A damaged
    /// checkpoint chain is the verification's finding, and commits that
    /// cannot be loaded leave each prefix to a read of its own.
    pub(crate) async fn load_register_history(
        &mut self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<(), BookError> {
        let prefixes = self.query(cx, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            let mut prefixes = std::collections::BTreeSet::new();
            for period in periods {
                cx.query().checkpoint().map_err(BookError::Context)?;
                if let Ok(refolded) =
                    fa_registers::checkpoint::refolded_prefixes(db, &cx.query(), book, period, head)
                {
                    prefixes.extend(refolded);
                }
            }
            Ok(prefixes)
        })?;
        if let Some(shortest) = prefixes.first()
            && prefixes.len() > 1
            && let Err(fgdb::RebuildError::Interrupted(error)) =
                self.db.ensure_delta_window(&cx.commit(), *shortest).await
        {
            return Err(BookError::Context(error));
        }
        Ok(())
    }

    /// [`AsyncBook::verify_registers`] for each of `periods`, in order, from
    /// one shared read of the book; the results stop after the first error.
    pub fn verify_registers_each(
        &self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<Vec<Result<Verification, BookError>>, BookError> {
        self.query(cx, |db, book| {
            Ok(
                fa_registers::verify_periods_with_context(db, &cx.query(), book, periods)
                    .into_iter()
                    .map(|result| result.map_err(BookError::from))
                    .collect(),
            )
        })
    }

    /// Refold one period's per-legal-entity register at the head and prove
    /// it against the journal (FA-INV-01 `per-entity`): per account and
    /// unit the entity cells sum to the plain fold's cell, every entry
    /// balances per unit and entity, and in a multi-entity book every leg
    /// names a declared entity. Findings are drift, never corrections.
    pub fn verify_entities(
        &self,
        cx: &PurposeContexts,
        period: &str,
    ) -> Result<fa_registers::EntityVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_entities(db, book, period, None)?)
        })
    }

    /// [`AsyncBook::verify_entities`] for each of `periods`, in order, from
    /// one read of the journal; the results stop after the first error.
    pub fn verify_entities_each(
        &self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<Vec<Result<fa_registers::EntityVerification, BookError>>, BookError> {
        self.query(cx, |db, book| {
            Ok(
                fa_registers::verify_entities_each(db, &cx.query(), book, periods, None)
                    .into_iter()
                    .map(|result| result.map_err(BookError::from))
                    .collect(),
            )
        })
    }

    pub async fn advance_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<fa_registers::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::advance(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    pub async fn rebuild_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<fa_registers::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::rebuild(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    /// [`AsyncBook::rebuild_registers`] for each of `periods`, in order, from
    /// one read of the book where that is exact (fa-rbs3); the results stop
    /// after the first error.
    pub async fn rebuild_registers_each(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
    ) -> Outcome<Vec<Result<fa_registers::Advance, BookError>>> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::rebuild_periods(
            &mut self.db,
            cx,
            &self.context,
            periods,
        )
        .await
        .into_iter()
        .map(|result| result.map_err(BookError::from))
        .collect()))
    }

    pub async fn checkpoint(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::Checkpointed> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit(
            capability,
            &fa_policy::Intent {
                principal,
                trunk: true,
                op: fa_policy::Op::Witness,
                book: self.context.book_id,
                legs: &[],
            },
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::current(capability, self.head(cx)?) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // Not revoked at that frontier, before the journal is read. The
        // exclusive book handle is the single writer, so no revocation can
        // commit between this read and the checkpoint's transaction; with
        // concurrent writers the read moves inside that transaction as a
        // witness, as post's does.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let prev_through = match self.accumulator_memo.history_floor_hint() {
            Some(through) => Some(through),
            None => self.query(cx, |db, book| match fa_notary::latest(db, None) {
                Ok(Some(prev))
                    if prev.state.book_id == book.book_id
                        && prev.state.branch_id == fa_model::Id128::TRUNK
                        && prev.recorded_at > prev.state.through_seq =>
                {
                    Ok(Some(prev.state.through_seq))
                }
                Ok(_) | Err(KernelError::Corrupt(_)) => Ok(None),
                Err(error) => Err(error.into()),
            })?,
        };
        if let Some(prev_through) = prev_through
            && let Err(fgdb::RebuildError::Interrupted(error)) = self
                .db
                .ensure_delta_window(&cx.commit(), prev_through)
                .await
        {
            return Err(BookError::Context(error));
        }
        let k_book = super::totals_index_key(&self.context);
        Ok(fa_notary::checkpoint_carried_with_totals(
            &mut self.db,
            cx,
            &self.context,
            &self.signer,
            &mut self.accumulator_memo,
            &k_book,
        )
        .await?)
    }

    /// Recompute every accumulator state from its journal prefix, and every
    /// checkpoint from the same prefix and this book's key.
    pub fn verify_accumulator(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_notary::AccumulatorVerification, BookError> {
        self.query(cx, |db, book| {
            let k_book = super::totals_index_key(book);
            Ok(fa_notary::verify_accumulator_with_totals(
                db,
                cx,
                book,
                &self.signer,
                Some(&k_book),
            )?)
        })
    }

    /// Verify the accumulator after optionally loading the native delta
    /// interval that lets one journal observation serve its entire chain.
    /// Current whole-book Read and Verify authority precede every read.
    /// Loading changes no durable state; unavailable history or a damaged
    /// chain keeps the original literal verification and its diagnostics.
    pub async fn verify_accumulator_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Verify,
                    "verifying the accumulator",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        let oldest = self.query(cx, |db, book| {
            let states = match fa_notary::chain(db, None) {
                Ok(states) => states,
                // Verification reports broken links as findings, so loading
                // an optional window must not turn them into an earlier error.
                Err(KernelError::Corrupt(_)) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            if states.len() < 2 {
                return Ok(None);
            }
            for (index, stored) in states.iter().enumerate() {
                let state = &stored.state;
                let previous = states.get(index + 1);
                let prior = previous.map(|stored| &stored.state);
                let evidence = match state.evidence_after {
                    None => prior.is_none_or(|state| state.evidence_after.is_none()),
                    Some(boundary) => boundary == fa_notary::state::chained_boundary(prior),
                };
                let access = match state.access_after {
                    None => prior.is_none_or(|state| state.access_after.is_none()),
                    Some(boundary) => {
                        boundary == fa_notary::state::chained_access_boundary(prior)
                            && state
                                .evidence_after
                                .is_some_and(|evidence| evidence <= boundary)
                    }
                };
                if state.book_id != book.book_id
                    || state.branch_id != fa_model::Id128::TRUNK
                    || stored.recorded_at <= state.through_seq
                    || !evidence
                    || !access
                    || previous.is_some_and(|previous| {
                        previous.state.through_seq >= state.through_seq
                            || previous.recorded_at > state.through_seq
                            || previous.state.leaf_count > state.leaf_count
                    })
                {
                    return Ok(None);
                }
            }
            Ok(states.last().map(|stored| stored.state.through_seq))
        })?;
        if let Some(oldest) = oldest
            && let Err(fgdb::RebuildError::Interrupted(error)) =
                self.db.ensure_delta_window(&cx.commit(), oldest).await
        {
            return Err(BookError::Context(error));
        }
        // The delta interval is an optional acceleration witness. Other
        // hydration failures leave the old window intact and the literal
        // verifier decides the result, just as after explicit retirement.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        Ok(Ok(self.verify_accumulator(cx)?))
    }

    /// Every journaled accumulator state, newest first, as `checkpoint`
    /// recorded them ([`crate::Book::checkpoints`] states the contract).
    pub fn checkpoints(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_notary::StoredState>, BookError> {
        self.query(cx, |db, _| Ok(fa_notary::chain(db, None)?))
    }

    /// The public key this book's transparency checkpoints are signed with
    /// (Ed25519, plan §13.2), for an outsider to verify them with.
    #[must_use]
    pub fn checkpoint_public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }
}
