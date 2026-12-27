use asupersync::fs::Vfs;
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{AsyncBook, signer};
use crate::book::{BookError, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    fn case_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::CaseRequest, BookError> {
        Ok(fa_journal::CaseRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open a restatement case (plan §8.3, Appendix B `OpenRestatementCase`,
    /// bead fa-75j4) over `periods`, numbered next among the book's cases.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        kind: fa_journal::CaseKind,
        periods: Vec<String>,
        narrative: Option<fa_model::Oid>,
        determination: Option<fa_journal::Determination>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        // The kernel sorts and dedups the body's periods; the description
        // names them the same way, so a retry that lists them in another
        // order is the identical request (plan §4.9).
        let mut periods = periods;
        periods.sort();
        periods.dedup();
        let description = format!("open {} case over {}", kind.name(), periods.join(", "));
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        let body = fa_journal::CaseBody {
            book_id: self.context.book_id,
            ordinal: 0,
            kind,
            periods,
            narrative,
            determination,
        };
        Ok(fa_journal::open_case(&mut self.db, cx, &self.context, body, req).await?)
    }

    /// Record case `ordinal`'s determination: the day it was made and the
    /// document recording its authority (plan §8.3, bead fa-75j4).
    pub async fn determine_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        determination: fa_journal::Determination,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("determine case {ordinal} on {}", determination.day.render());
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::determine_case(
                &mut self.db,
                cx,
                &self.context,
                ordinal,
                determination,
                req,
            )
            .await?,
        )
    }

    /// Rehearse case `ordinal` (Determined → Rehearsed) with `rehearsal`.
    /// Crate-private: [`crate::Book::rehearse_case`] derives the rehearsal
    /// from a diff certificate it has replayed and retained, so no caller
    /// names a scenario, fork or periods the certificate does not state.
    pub(crate) async fn rehearse_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        rehearsal: fa_journal::Rehearsal,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("rehearse case {ordinal} on scenario {}", rehearsal.scenario);
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::rehearse_case(&mut self.db, cx, &self.context, ordinal, rehearsal, req)
                .await?,
        )
    }

    /// The effect manifest case `ordinal`'s approvers approve.
    pub fn case_manifest(
        &self,
        cx: &PurposeContexts,
        ordinal: u32,
    ) -> Outcome<fa_journal::CaseManifest> {
        self.query(cx, |db, context| {
            Ok(fa_journal::case_manifest(db, context, ordinal)?)
        })
    }

    /// Approve case `ordinal` (Rehearsed → Approved) citing `approvals` of
    /// its manifest ([`crate::Book::approve_case`] states the contract).
    pub async fn approve_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        approvals: Vec<VId>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("approve case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::approve_case(&mut self.db, cx, &self.context, ordinal, approvals, req)
                .await?,
        )
    }

    /// Post case `ordinal` (Approved → Posted): its manifest's entries in
    /// one batch with its Post record ([`crate::Book::post_case`] states the
    /// contract).
    pub async fn post_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        self.post_case_with_crash(
            cx,
            capability,
            ordinal,
            effective_date,
            idempotency_key,
            None,
        )
        .await
    }

    /// [`Self::post_case`] through the substrate's production crash-point
    /// seam, for the lab campaign that crashes the Post's one publication
    /// (fa-75j4, fa-0fl). `None` is `post_case`.
    #[doc(hidden)]
    pub async fn post_case_with_crash(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = format!("post case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::post_case_with_crash(
            &mut self.db,
            cx,
            &self.context,
            ordinal,
            req,
            crash_at,
        )
        .await?)
    }

    /// Disclose case `ordinal` (Posted → Disclosed) in `document`
    /// ([`crate::Book::disclose_case`] states the contract).
    #[allow(clippy::too_many_arguments)]
    pub async fn disclose_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        self.disclose_case_with_equity(
            cx,
            capability,
            ordinal,
            document,
            comparisons,
            &[],
            effective_date,
            idempotency_key,
        )
        .await
    }

    /// Disclose the mandatory statement questions plus optional independently
    /// selected equity comparisons of current-period prior-period adjustments.
    /// Supplemental evidence cannot replace any mandatory statement question.
    #[allow(clippy::too_many_arguments)]
    pub async fn disclose_case_with_equity(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        equity: &[crate::CaseEquityDisclosureComparison],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (post, validated) = match self
            .validate_case_disclosure_comparisons(cx, &capability, ordinal, comparisons, equity)
            .await?
        {
            Ok(validated) => validated,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = format!("disclose case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::disclose_case(
            &mut self.db,
            cx,
            &self.context,
            ordinal,
            document,
            post,
            &validated,
            req,
        )
        .await?)
    }

    /// Close case `ordinal` (Disclosed → Closed).
    pub async fn close_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = format!("close case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::close_case(&mut self.db, cx, &self.context, ordinal, req).await?)
    }

    /// Restatement case `ordinal` as its records state it.
    pub fn case(
        &self,
        cx: &PurposeContexts,
        ordinal: u32,
    ) -> Result<Option<fa_journal::CaseView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_case(db, context, ordinal)?)
        })
    }

    /// Every restatement case of the book, by ordinal.
    pub fn cases(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::CaseView>, BookError> {
        self.query(cx, |db, context| Ok(fa_journal::list_cases(db, context)?))
    }

    /// Total unmatched bank statement lines across all retained bank imports at
    /// the head, and the first manifest with unmatched lines (in import order).
    pub fn unmatched_bank_lines(
        &self,
        cx: &PurposeContexts,
    ) -> Result<(usize, Option<fa_model::Oid>), BookError> {
        self.query(cx, |db, context| {
            let head = db.frontier().map_err(fa_journal::KernelError::Read)?;
            Ok(fa_journal::import::bank::unmatched_bank_lines_at(
                db,
                context.book_id,
                head,
            )?)
        })
    }

    fn production_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::ProductionRequest, BookError> {
        Ok(fa_journal::ProductionRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open the production profile of `profile.matter` (plan §13.2, bead
    /// fa-6l9): its Bates prefix and first number, journaled once per matter.
    pub async fn open_production(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        profile: fa_journal::ProductionProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProductionOpened> {
        let description = format!("open production profile for matter {}", profile.matter);
        let req = self.production_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::open_production(&mut self.db, cx, &self.context, profile, req).await?)
    }

    /// Produce `documents` in `matter`: each document the matter has not
    /// produced receives the next Bates numbers, journaled by one Produce
    /// record; a produced document keeps its range.
    pub async fn produce(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        matter: &str,
        documents: Vec<fa_journal::ProducedDocument>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Produced> {
        let description = format!("produce {} documents in matter {matter}", documents.len());
        let req = self.production_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::produce(&mut self.db, cx, &self.context, matter, documents, req).await?)
    }

    /// The production profile of `matter` and every range it assigned.
    pub fn production(
        &self,
        cx: &PurposeContexts,
        matter: &str,
    ) -> Result<Option<fa_journal::ProductionView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_production(db, context, matter)?)
        })
    }

    /// Every matter's production profile.
    pub fn productions(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::ProductionView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_productions(db, context)?)
        })
    }

    /// Every matter's Bates range for `document` (plan §13.2: a document
    /// produced in two matters carries both ranges).
    pub fn document_bates_ranges(
        &self,
        cx: &PurposeContexts,
        document: &fa_model::Oid,
    ) -> Result<Vec<(fa_journal::ProductionProfile, fa_journal::RecordedRange)>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::document_ranges(db, context, document)?)
        })
    }

    /// Mark `document` as exhibit `label` in `matter` (plan §13.2, Appendix B
    /// `MarkExhibit`).
    pub async fn mark_exhibit(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        matter: &str,
        document: fa_model::Oid,
        label: &str,
    ) -> Outcome<fa_journal::ExhibitMarkedOutcome> {
        Ok(fa_journal::mark_exhibit(
            &mut self.db,
            cx,
            &self.context,
            &capability,
            signer(&self.principal_key),
            matter,
            document,
            label,
        )
        .await?)
    }

    fn engagement_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::EngagementRequest, BookError> {
        Ok(fa_journal::EngagementRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open the engagement `profile.engagement` (plan §11.12, bead fa-zgn):
    /// its kind, scope periods and stated materiality parameters, journaled
    /// once per engagement id.
    pub async fn open_engagement(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        profile: fa_journal::EngagementProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::EngagementOpened> {
        let description = format!("open engagement {}", profile.engagement);
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::open_engagement(&mut self.db, cx, &self.context, profile, req).await?)
    }

    /// Propose a draft correcting entry in `engagement`; it never posts.
    /// `description` is sealed like an entry's.
    #[allow(clippy::too_many_arguments)]
    pub async fn propose_adjustment(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        effective_date: DateDay,
        legs: Vec<fa_journal::ProposalLeg>,
        description: &str,
        record_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentProposed> {
        let req =
            self.engagement_request(cx, capability, record_date, description, idempotency_key)?;
        Ok(fa_journal::propose_adjustment(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            effective_date,
            legs,
            req,
        )
        .await?)
    }

    /// Book or pass proposal `ordinal` of `engagement`, once.
    #[allow(clippy::too_many_arguments)]
    pub async fn decide_adjustment(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        ordinal: u32,
        decision: fa_journal::AdjustmentDecision,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentDecided> {
        let description = match decision {
            fa_journal::AdjustmentDecision::Book { .. } => {
                format!("book engagement {engagement} proposal {ordinal}")
            }
            fa_journal::AdjustmentDecision::Pass { .. } => {
                format!("pass engagement {engagement} proposal {ordinal}")
            }
        };
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::decide_adjustment(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            ordinal,
            decision,
            req,
        )
        .await?)
    }

    /// File `document` in `engagement`'s workpaper index, once; after the
    /// documentation completion the filing is an addition after completion.
    pub async fn file_workpaper(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        document: fa_model::Oid,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::WorkpaperFiled> {
        let description = format!("file a workpaper in engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::file_workpaper(&mut self.db, cx, &self.context, engagement, document, req)
                .await?,
        )
    }

    /// File the Lantern finding `finding` in `engagement`'s index, once;
    /// after the documentation completion the filing is an addition after
    /// completion.
    pub async fn file_finding(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        finding: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::FindingFiled> {
        let description = format!("file a finding in engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::file_finding(&mut self.db, cx, &self.context, engagement, finding, req)
                .await?,
        )
    }

    /// File the procedure run whose certificate this book retains under
    /// `certificate` in `engagement`'s index. The procedure and whether it
    /// had anything to test are read from the certificate, never stated by
    /// the caller. `reason_code` (scope `untested_procedure`) says why the
    /// engagement rests on a run that had nothing to test.
    #[allow(clippy::too_many_arguments)]
    pub async fn file_procedure_run(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        certificate: &[u8; 32],
        reason_code: Option<u16>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProcedureRunFiled> {
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), &capability, certificate)
            .await?
        {
            Ok(artifact) => artifact,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(certified) = artifact.as_procedure() else {
            return Ok(Err(fa_journal::refusal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                format!(
                    "certificate C:{} is of the family {}; an engagement's index takes the certificate of a procedure run",
                    fa_journal::evidence::hex(certificate),
                    artifact.family().name()
                ),
                "plan §11.12 (an engagement holds documents, findings and procedure runs)",
                "`fa procedure run <procedure> --certify` retains a run's certificate and prints its oid",
            )));
        };
        let report = certified.report();
        let run = fa_journal::EngagementProcedureRun {
            certificate: *certificate,
            procedure: report.procedure.clone(),
            version: report.version,
            outcome: crate::procedure_certificate::coverage_outcome(report),
        };
        let description = format!("file a procedure run in engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::file_procedure_run(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            run,
            reason_code,
            req,
        )
        .await?)
    }

    /// Journal `engagement`'s documentation completion, once (AS 1215.15).
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_documentation(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        report_release: Option<DateDay>,
        completion_day: DateDay,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::DocumentationCompleted> {
        let description = format!("complete the documentation of engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::complete_documentation(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            report_release,
            completion_day,
            req,
        )
        .await?)
    }

    /// Journal a sample drawn in `draw.engagement` before any of its items
    /// is shown (bead fa-r8zg.54), with the chain commitment at the record's
    /// sequence, which the sample's seed depends on.
    pub async fn record_draw(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        draw: fa_journal::SampleDraw,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<(fa_journal::DrawRecorded, [u8; 32])> {
        let description = format!(
            "record a {} sample drawn in engagement {}",
            draw.method.name(),
            draw.engagement
        );
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        let recorded =
            match fa_journal::record_draw(&mut self.db, cx, &self.context, draw, req).await? {
                Ok(recorded) => recorded,
                Err(refusal) => return Ok(Err(refusal)),
            };
        Ok(
            fa_journal::chain_commitment_at(&mut self.db, cx, recorded.recorded_at)
                .await?
                .map(|chain| (recorded, chain)),
        )
    }

    /// The substrate's chain commitment at `at` (bead fa-r8zg.54): a
    /// recorded draw's seed depends on the one at its record's sequence.
    pub async fn chain_commitment_at(
        &mut self,
        cx: &PurposeContexts,
        at: CommitSeq,
    ) -> Outcome<[u8; 32]> {
        Ok(fa_journal::chain_commitment_at(&mut self.db, cx, at).await?)
    }

    /// Journal `engagement`'s carry-forward of `prior`'s uncorrected
    /// misstatements (plan §11.12, SAB 108).
    #[allow(clippy::too_many_arguments)]
    pub async fn carry_forward(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        self.carry_forward_qualified(
            cx,
            capability,
            engagement,
            prior,
            turned_around,
            corrected,
            Vec::new(),
            Vec::new(),
            effective_date,
            idempotency_key,
        )
        .await
    }

    /// Carry forward an engagement's complete unresolved source ancestry,
    /// optionally disposing of older items by originating engagement/ordinal.
    #[allow(clippy::too_many_arguments)]
    pub async fn carry_forward_qualified(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        turned_around_sources: Vec<fa_journal::CarryForwardSource>,
        corrected_sources: Vec<fa_journal::CarryForwardSource>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        let description =
            format!("carry engagement {prior}'s uncorrected misstatements into {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::carry_forward_qualified(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            prior,
            turned_around,
            corrected,
            turned_around_sources,
            corrected_sources,
            req,
        )
        .await?)
    }

    /// The engagement `engagement` and every proposal it journaled.
    pub fn engagement(
        &self,
        cx: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<fa_journal::EngagementView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_engagement(db, context, engagement)?)
        })
    }

    /// The complete native SUD source ancestry, with its oldest engagement
    /// first, bounded and checked before monetary replay.
    pub fn uncorrected_engagement_chain(
        &self,
        cx: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<Vec<fa_journal::EngagementView>>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_uncorrected_engagement_chain(
                db, context, engagement,
            )?)
        })
    }

    /// The standing out-of-period corrections effective in `scope_periods`
    /// (plan §8.2, §11.12): `Adjusting` entries carrying
    /// `fa:prior-period-error:v1` that no reversal or replacement has
    /// superseded, at the head, in journal order.
    pub fn out_of_period_corrections(
        &self,
        cx: &PurposeContexts,
        scope_periods: &[String],
    ) -> Result<Vec<fa_journal::OutOfPeriodCorrection>, BookError> {
        self.query(cx, |db, book| {
            let seq = fa_registers::resolve_known_at(db, None)?;
            let mut corrections = Vec::new();
            for (vid, entry, _) in fa_registers::entries_at(db, book, seq)? {
                let p = &entry.proposal;
                let relates_to = match fa_journal::prior_period_error(p) {
                    Ok(Some(relates_to)) => relates_to,
                    Ok(None) => continue,
                    Err(why) => {
                        return Err(fa_journal::KernelError::Corrupt(format!(
                            "entry {:032x}: {why}",
                            vid.0
                        ))
                        .into());
                    }
                };
                // The period its date resolves to: a posting names its
                // period only when the intent declared one.
                if !scope_periods.contains(&fa_registers::entry_period(book, &entry)?) {
                    continue;
                }
                if fa_journal::superseder_at(db, vid, seq)?.is_some() {
                    continue;
                }
                corrections.push(fa_journal::OutOfPeriodCorrection {
                    entry: vid,
                    effective_date: p.effective_date,
                    relates_to,
                    legs: p
                        .legs
                        .iter()
                        .map(|leg| fa_journal::ProposalLeg {
                            side: leg.side,
                            account: leg.account_ref,
                            amount: leg.amount,
                        })
                        .collect(),
                });
            }
            Ok(corrections)
        })
    }

    /// Every engagement of the book.
    pub fn engagements(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::EngagementView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_engagements(db, context)?)
        })
    }

    fn scenario_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
    ) -> Result<fa_journal::ScenarioRequest, BookError> {
        Ok(fa_journal::ScenarioRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
        })
    }

    /// Fork the scenario `name` (plan §15.2, Appendix B `ForkScenario`,
    /// fa-k07b): a counterfactual over the trunk prefix at `fork.at` (the
    /// head when absent), owned by the capability's holder.
    pub async fn open_scenario(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        self.open_scenario_with_rule(
            cx,
            capability,
            name,
            fork,
            fa_journal::scenario::ScenarioPeriodRule::AsRecorded,
            effective_date,
            description,
        )
        .await
    }

    /// Fork the scenario `name` with an explicit period-state rule (`fa-r8zg.39`).
    #[allow(clippy::too_many_arguments)]
    pub async fn open_scenario_with_rule(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        period_rule: fa_journal::scenario::ScenarioPeriodRule,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::scenario::open_scenario_with_rule(
            &mut self.db,
            cx,
            &self.context,
            name,
            fork,
            period_rule,
            req,
        )
        .await?)
    }

    /// Recorded trunk period states at `at` for every period ending on or after `from`.
    pub(crate) fn recorded_period_states_at(
        &self,
        cx: &PurposeContexts,
        at: CommitSeq,
        from: DateDay,
    ) -> Result<Vec<(String, fa_time::PeriodState)>, BookError> {
        self.query(cx, |db, _| {
            Ok(fa_journal::scenario::recorded_period_states_at(
                db, at, from,
            )?)
        })
    }

    /// Fork the receivership (plan §15.6, fa-k07b): a book-scope legal hold
    /// over the trunk recorded through the appointment sequence (`at`, the
    /// head when absent) on the order `authority`, then the `receivership`
    /// scenario forked there with the order as its assumption document.
    pub async fn fork_receivership(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        authority: fa_model::Oid,
        at: Option<CommitSeq>,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ReceivershipForked> {
        let hold_description = self.seal_text(
            cx,
            &format!("{description}: legal hold on the pre-appointment trunk"),
        )?;
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::fork_receivership(
            &mut self.db,
            cx,
            &self.context,
            authority,
            at,
            hold_description,
            req,
        )
        .await?)
    }

    /// Admit `capability` to change the REA schema before the change reads
    /// anything (doctrine 8).
    pub fn admit_rea_change(
        &self,
        cx: &PurposeContexts,
        principal_ref: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::rea::admit_rea_change(
                db,
                context,
                principal_ref,
                capability,
            )?)
        })
    }

    /// Admit `capability` to run an intent in a scenario, before the scenario
    /// is read or materialized (doctrine 8).
    pub fn admit_scenario_plan(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_plan(
                db, context, capability,
            )?)
        })
    }

    /// Admit `intent` into the scenario `name` before anything is rehearsed
    /// for it: every check of the Plan record but the write. `Some` is the
    /// recorded outcome of an identical retry.
    pub fn admit_scenario_intent(
        &self,
        cx: &PurposeContexts,
        name: &str,
        intent: &fa_journal::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_intent(
                db, context, name, intent, capability,
            )?)
        })
    }

    pub(crate) fn admit_scenario_candidates(
        &self,
        cx: &PurposeContexts,
        name: &str,
        intents: &[fa_journal::PostIntent],
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_candidates(
                db, context, name, intents, capability,
            )?)
        })
    }

    /// Admit all members before scenario observation; an identical complete
    /// retry returns its original atomic control.
    pub fn admit_scenario_batch(
        &self,
        cx: &PurposeContexts,
        name: &str,
        batch: &fa_journal::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_batch(
                db, context, name, batch, capability,
            )?)
        })
    }

    pub(crate) async fn record_scenario_batch(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan atomic batch into scenario {name}");
        let req = self.scenario_request(cx, capability, date, &description)?;
        Ok(fa_journal::scenario::plan_batch_into_scenario(
            &mut self.db,
            cx,
            &self.context,
            name,
            batch,
            req,
        )
        .await?)
    }

    /// Journal `intent` into the open scenario `name`. The kernel checks its
    /// authority and shape but cannot rehearse it, so this stays inside the
    /// crate: an unrehearsed intent the
    /// replay refuses would break every later materialization of the
    /// scenario. [`crate::Book::run_in_scenario`] rehearses, then records.
    pub(crate) async fn record_scenario_intent(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into scenario {name}");
        let req = self.scenario_request(cx, capability, date, &description)?;
        Ok(
            fa_journal::plan_into_scenario(&mut self.db, cx, &self.context, name, intent, req)
                .await?,
        )
    }

    /// Close the open scenario `name`; nothing is deleted.
    pub async fn discard_scenario(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::discard_scenario(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// The scenario `name` as its records state it, under current whole-book Read authority.
    pub fn scenario(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::ScenarioView>> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(self.scenario_internal(cx, name)?))
    }

    /// Read a single scenario after the calling workflow has admitted its authority.
    pub(crate) fn scenario_internal(
        &self,
        cx: &PurposeContexts,
        name: &str,
    ) -> Result<Option<fa_journal::ScenarioView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_scenario(db, context, name)?)
        })
    }

    /// Every scenario of the book, under current whole-book Read authority.
    pub fn scenarios(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ScenarioView>> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, context| {
            Ok(Ok(fa_journal::list_scenarios(db, context)?))
        })
    }
}
