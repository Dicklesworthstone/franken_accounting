//! Restatement cases, productions, audit engagements, uncorrected misstatements, and scenario facade methods on [`Book`].

use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, Outcome, Store};

/// What an engagement's summary of uncorrected misstatements is computed
/// from (plan §11.12).
struct UncorrectedInputs {
    view: fa_journal::EngagementView,
    corrections: Vec<fa_journal::OutOfPeriodCorrection>,
    /// Original proposals from the checked ancestry, never transformed
    /// carried balance-sheet amounts or an ordinal in the wrong engagement.
    source_proposals:
        std::collections::BTreeMap<fa_journal::CarryForwardSource, fa_journal::ProposedAdjustment>,
    summary: fa_journal::UncorrectedSummary,
}

impl Book {
    /// Open a restatement case over `periods` (plan §8.3, Appendix B
    /// `OpenRestatementCase`, bead fa-75j4): numbered next among the book's
    /// cases, `Proposed` (or `Determined` when the determination is given).
    #[allow(clippy::too_many_arguments)]
    pub fn open_case(
        &mut self,
        capability: fa_journal::Capability,
        kind: fa_journal::CaseKind,
        periods: Vec<String>,
        narrative: Option<fa_model::Oid>,
        determination: Option<fa_journal::Determination>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_case(
            &purposes, capability, kind, periods, narrative, determination, effective_date,
            idempotency_key,
        )))
    }

    /// Record case `ordinal`'s determination (plan §8.3, bead fa-75j4).
    pub fn determine_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        determination: fa_journal::Determination,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.determine_case(
            &purposes, capability, ordinal, determination, effective_date, idempotency_key,
        )))
    }

    /// Rehearse case `ordinal` on a scenario (plan §8.3: Determined →
    /// Rehearsed, "with the as-reported-vs-as-restated diff certificate
    /// attached"). `certificate` is the scenario's diff certificate (`fa
    /// scenario diff --certify`): it is replayed in full and retained in the
    /// book under its digest (read and produce), then the Rehearse record
    /// (restate) journals the scenario, the retained certificate, the fork
    /// and the periods the diff covers, which must include every period the
    /// case affects. `restate` is judged before the replay writes anything.
    pub fn rehearse_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        certificate: &crate::ScenarioDiffCertificate,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        if let Err(denial) = fa_policy::require(
            &capability,
            fa_policy::Op::Restate,
            "rehearsing a restatement case",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let periods = match &certificate.trunk().selection {
            crate::ReportSelection::TrialBalance(
                crate::TrialBalanceSelection::Periods(periods)
                | crate::TrialBalanceSelection::Activity(periods),
            ) => periods.clone(),
            _ => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::CASE_REHEARSAL,
                    fa_journal::exit::REFUSAL,
                    "a rehearsal's diff certificate compares named periods; this one does not",
                    "plan §8.3 (Rehearsed: with the as-reported-vs-as-restated diff certificate attached)",
                    "certify the scenario's diff with --period <code> for every period the case affects",
                )));
            }
        };
        let principal = capability.holder();
        let retained = match self.retain_scenario_diff(principal, &capability, certificate)? {
            Ok(retained) => retained,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let rehearsal = fa_journal::Rehearsal {
            scenario: certificate.name().to_string(),
            certificate: retained.digest,
            fork_at: certificate.trunk().known_at,
            periods,
            intents: certificate.intents().to_vec(),
        };
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.rehearse_case(
            &purposes, capability, ordinal, rehearsal, effective_date, idempotency_key,
        )))
    }

    /// The effect manifest a Rehearsed case's approvers approve (plan §8.3):
    /// each entry the case will post (its Plan record, intent digest and
    /// planner) under the case's body and rehearsal. `fa approve --proposal`
    /// over its digest records an approval.
    pub fn case_manifest(
        &self,
        capability: &fa_policy::Capability,
        ordinal: u32,
    ) -> Outcome<fa_journal::CaseManifest> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.store, core => core.case_manifest(&scope.purposes, ordinal))
    }

    /// Approve case `ordinal` (plan §8.3: Rehearsed → Approved, "dual control,
    /// by principals … neither of whom prepared any entry in the case").
    /// `approvals` are Approval vertices of the manifest's digest; the
    /// `case-approve` rule (restate preparer, two Human approvers) decides
    /// them at commit with the manifest's planners as the case's preparers.
    pub fn approve_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        approvals: Vec<VId>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_case(
            &purposes, capability, ordinal, approvals, effective_date, idempotency_key,
        )))
    }

    /// Post case `ordinal` (plan §8.3: Approved → Posted, "the case's
    /// entries commit in one batch"). Each manifest entry is the planned
    /// intent as the case's class under `capability`'s holder, carrying
    /// extension 23 `fa:case-member:v1`, through every posting law: its
    /// matrix row and SoD rule are decided over the case's approvals, with
    /// the poster as preparer and the planners as the case's preparers. The
    /// entries, the Post record and the case's state change are one commit,
    /// and a case's entry reaches trunk no other way. Every kind posts: a
    /// PriorPeriodAdjustment case's entries are new; a Revision's (Revises)
    /// and a Restatement's or PolicyChangeRetrospective's (Restates) each
    /// supersede one standing target with delta legs.
    pub fn post_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.post_case(
            &purposes, capability, ordinal, effective_date, idempotency_key,
        )))
    }

    /// Disclose case `ordinal` (plan §8.3: Posted → Disclosed, "the
    /// disclosure document is attested") in `document`: a Disclosure
    /// document of this book over which a principal other than its uploader
    /// has recorded a Reviewed attestation ([`Book::record_review`]). Both
    /// are read as point witnesses in the record's transaction; anything
    /// else is FA-REF-179. Every expected original-report-to-Post statement
    /// comparison must be retained and supplied explicitly. Each exact question
    /// and both sources are validated before publication (FA-REF-203 otherwise).
    #[allow(clippy::too_many_arguments)]
    pub fn disclose_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.disclose_case(
            &purposes, capability, ordinal, document, comparisons, effective_date, idempotency_key,
        )))
    }

    /// Disclose every mandatory statement comparison and optional complete
    /// equity questions at the case's atomic Post. Each supplemental comparison
    /// must concern an actual current posting period of a prior-period
    /// adjustment and replay against its independently supplied request.
    #[allow(clippy::too_many_arguments)]
    pub fn disclose_case_with_equity(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        equity: &[crate::CaseEquityDisclosureComparison],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.disclose_case_with_equity(
            &purposes, capability, ordinal, document, comparisons, equity, effective_date, idempotency_key,
        )))
    }

    /// Close case `ordinal` (plan §8.3: Disclosed → Closed), its last record.
    pub fn close_case(
        &mut self,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_case(
            &purposes, capability, ordinal, effective_date, idempotency_key,
        )))
    }

    /// Restatement case `ordinal` as its records state it.
    pub fn case(
        &self,
        capability: &fa_policy::Capability,
        ordinal: u32,
    ) -> Outcome<Option<fa_journal::CaseView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.case(&scope.purposes, ordinal))?,
        ))
    }

    /// Fixed original-reporting-versus-Post questions for a correction case,
    /// including the source evidence and the opening balance sheet.
    pub fn case_statement_diff_requests(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        audience: Option<fa_journal::IssuedTo>,
    ) -> Outcome<Vec<crate::CaseStatementDiffRequest>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_statement_diff_requests(
            &purposes, principal, capability, ordinal, audience,
        )))
    }

    /// Select the explicit equity question for one actual PPA posting period.
    /// Its before side is immediately before Post, never an issuance claim.
    pub fn case_equity_diff_request(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        selection: &crate::CaseEquityComparisonSelection,
    ) -> Outcome<crate::EquityRollForwardDiffRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_equity_diff_request(
            &purposes, principal, capability, ordinal, selection,
        )))
    }

    /// Read the case-bound current-period equity effect without Produce
    /// authority or certificate retention. Both reports use the same existing
    /// equity engine and the exact case Post frontiers.
    pub fn case_equity_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        ordinal: u32,
        selection: &crate::CaseEquityComparisonSelection,
    ) -> Outcome<(
        crate::EquityRollForwardDiffRequest,
        crate::EquityRollForwardDiff,
    )> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_equity_diff(
            &purposes, principal, capability, ordinal, selection,
        )))
    }

    /// Read one fixed case statement comparison, including an approved custom
    /// layout, under current Read authority. This does not certify or publish.
    pub fn case_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        question: &crate::CaseStatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.case_statement_diff(
            &purposes, principal, capability, question,
        )))
    }

    /// Certify one fixed case comparison and preserve its exact originally
    /// issued source certificate when that source asks the selected question.
    pub fn certify_case_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        question: &crate::CaseStatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_case_statement_diff(
            &purposes, principal, capability, question,
        )))
    }

    /// Every restatement case of the book, by ordinal.
    pub fn cases(&self, capability: &fa_policy::Capability) -> Outcome<Vec<fa_journal::CaseView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.cases(&scope.purposes))?,
        ))
    }

    /// Total unmatched bank statement lines across all retained bank imports at
    /// the head, and the first manifest with unmatched lines (in import order).
    pub fn unmatched_bank_lines(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<(usize, Option<fa_model::Oid>)> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.unmatched_bank_lines(&scope.purposes))?,
        ))
    }

    /// Open the production profile of `profile.matter` (plan §13.2, bead
    /// fa-6l9): its Bates prefix and first number, journaled once per matter.
    pub fn open_production(
        &mut self,
        capability: fa_journal::Capability,
        profile: fa_journal::ProductionProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProductionOpened> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_production(
            &purposes, capability, profile, effective_date, idempotency_key,
        )))
    }

    /// Produce `documents` in `matter`: each document the matter has not
    /// produced receives the next Bates numbers, journaled by one Produce
    /// record; a produced document keeps its range.
    pub fn produce(
        &mut self,
        capability: fa_journal::Capability,
        matter: &str,
        documents: Vec<fa_journal::ProducedDocument>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Produced> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.produce(
            &purposes, capability, matter, documents, effective_date, idempotency_key,
        )))
    }

    /// The production profile of `matter` and every range it assigned.
    /// One matter's production profile and every Bates range assigned under it.
    /// Admits whole-book `Read` or current trunk `Produce` (`ProductionControl`).
    pub fn production(
        &self,
        capability: &fa_policy::Capability,
        matter: &str,
    ) -> Outcome<Option<fa_journal::ProductionView>> {
        let purposes = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope.purposes,
            Err(read_refusal) => {
                if fa_policy::admit_class(
                    capability,
                    &fa_policy::Intent {
                        principal: capability.holder(),
                        trunk: true,
                        op: fa_policy::Op::Produce,
                        book: self.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::PRODUCTION_CONTROL,
                )
                .is_ok()
                {
                    match self.admit_current(capability)? {
                        Ok(()) => self.purposes(),
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                } else {
                    return Ok(Err(read_refusal));
                }
            }
        };
        Ok(Ok(
            with_store!(&self.store, core => core.production(&purposes, matter))?,
        ))
    }

    pub(crate) fn production_internal(
        &self,
        matter: &str,
    ) -> Result<Option<fa_journal::ProductionView>, BookError> {
        with_store!(&self.store, core => core.production(&self.purposes(), matter))
    }

    /// Every matter's production profile.
    pub fn productions(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ProductionView>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.productions(&scope.purposes))?,
        ))
    }

    /// Every matter's Bates range for `document`.
    pub fn document_bates_ranges(
        &self,
        capability: &fa_policy::Capability,
        document: &fa_model::Oid,
    ) -> Outcome<Vec<(fa_journal::ProductionProfile, fa_journal::RecordedRange)>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.document_bates_ranges(&scope.purposes, document))?,
        ))
    }

    /// Mark `document` as exhibit `label` in `matter` (plan §13.2, Appendix B
    /// `MarkExhibit`).
    pub fn mark_exhibit(
        &mut self,
        capability: fa_journal::Capability,
        matter: &str,
        document: fa_model::Oid,
        label: &str,
    ) -> Outcome<fa_journal::ExhibitMarkedOutcome> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.mark_exhibit(
            &purposes, capability, matter, document, label,
        )))
    }

    /// Open the engagement `profile.engagement` (plan §11.12, bead fa-zgn):
    /// its kind, scope periods and stated materiality parameters.
    pub fn open_engagement(
        &mut self,
        capability: fa_journal::Capability,
        profile: fa_journal::EngagementProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::EngagementOpened> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_engagement(
            &purposes, capability, profile, effective_date, idempotency_key,
        )))
    }

    /// Propose a draft correcting entry in `engagement`; it never posts.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_adjustment(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        effective_date: DateDay,
        legs: Vec<fa_journal::ProposalLeg>,
        description: &str,
        record_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentProposed> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_adjustment(
            &purposes, capability, engagement, effective_date, legs, description, record_date,
            idempotency_key,
        )))
    }

    /// Book or pass proposal `ordinal` of `engagement`, once.
    pub fn decide_adjustment(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        ordinal: u32,
        decision: fa_journal::AdjustmentDecision,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentDecided> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.decide_adjustment(
            &purposes, capability, engagement, ordinal, decision, effective_date, idempotency_key,
        )))
    }

    /// File `document` in `engagement`'s workpaper index, once.
    pub fn file_workpaper(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        document: fa_model::Oid,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::WorkpaperFiled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.file_workpaper(
            &purposes, capability, engagement, document, effective_date, idempotency_key,
        )))
    }

    /// File the Lantern finding `finding` in `engagement`'s index, once.
    pub fn file_finding(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        finding: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::FindingFiled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.file_finding(
            &purposes, capability, engagement, finding, effective_date, idempotency_key,
        )))
    }

    /// File the procedure run whose certificate this book retains under
    /// `certificate` in `engagement`'s index; `reason_code` says why the
    /// engagement rests on a run that had nothing to test.
    pub fn file_procedure_run(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        certificate: &[u8; 32],
        reason_code: Option<u16>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProcedureRunFiled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.file_procedure_run(
            &purposes, capability, engagement, certificate, reason_code, effective_date,
            idempotency_key,
        )))
    }

    /// Journal `engagement`'s documentation completion, once (AS 1215.15).
    pub fn complete_documentation(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        report_release: Option<DateDay>,
        completion_day: DateDay,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::DocumentationCompleted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.complete_documentation(
            &purposes, capability, engagement, report_release, completion_day, effective_date,
            idempotency_key,
        )))
    }

    /// Journal `engagement`'s carry-forward of `prior`'s uncorrected
    /// misstatements (plan §11.12, SAB 108).
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward(
        &mut self,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        self.carry_forward_qualified(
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
    }

    /// Carry forward the complete unresolved ancestry of `prior`. Qualified
    /// source identities can turn around or correct older inherited items;
    /// bare ordinals always refer to `prior`'s own proposals.
    #[allow(clippy::too_many_arguments)]
    pub fn carry_forward_qualified(
        &mut self,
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
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.carry_forward_qualified(
            &purposes, capability, engagement, prior, turned_around, corrected,
            turned_around_sources, corrected_sources, effective_date,
            idempotency_key,
        )))
    }

    /// The engagement `engagement` and every proposal it journaled.
    fn admit_engagement_read(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<fgdb_types::PurposeContexts> {
        match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => Ok(Ok(scope.purposes)),
            Err(read_refusal) => {
                if fa_policy::admit_class(
                    capability,
                    &fa_policy::Intent {
                        principal: capability.holder(),
                        trunk: true,
                        op: fa_policy::Op::Produce,
                        book: self.context().book_id,
                        legs: &[],
                    },
                    fa_model::EntryClass::ENGAGEMENT_CONTROL,
                )
                .is_ok()
                {
                    match self.admit_current(capability)? {
                        Ok(()) => Ok(Ok(self.purposes())),
                        Err(refusal) => Ok(Err(refusal)),
                    }
                } else {
                    Ok(Err(read_refusal))
                }
            }
        }
    }

    /// Journal a sample drawn in `draw.engagement` before any of its items
    /// is shown (bead fa-r8zg.54), and the chain commitment at the record's
    /// sequence, which the sample's seed depends on.
    pub fn record_draw(
        &mut self,
        capability: fa_journal::Capability,
        draw: fa_journal::SampleDraw,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<(fa_journal::DrawRecorded, [u8; 32])> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_draw(
            &purposes, capability, draw, effective_date, idempotency_key,
        )))
    }

    /// The substrate's chain commitment at `at`, which the seed of the draw
    /// recorded there depends on (bead fa-r8zg.54). Admits what reading an
    /// engagement admits.
    pub fn chain_commitment_at(
        &mut self,
        capability: &fa_policy::Capability,
        at: CommitSeq,
    ) -> Outcome<[u8; 32]> {
        let purposes = match self.admit_engagement_read(capability)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.chain_commitment_at(&purposes, at),
        ))
    }

    /// One engagement's profile and recorded lifecycle controls.
    /// Admits whole-book `Read` or current trunk `Produce` (`EngagementControl`).
    pub fn engagement(
        &self,
        capability: &fa_policy::Capability,
        engagement: &str,
    ) -> Outcome<Option<fa_journal::EngagementView>> {
        let purposes = match self.admit_engagement_read(capability)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.engagement(&purposes, engagement))?,
        ))
    }

    /// Every engagement of the book.
    /// Admits whole-book `Read` or current trunk `Produce` (`EngagementControl`).
    pub fn engagements(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::EngagementView>> {
        let purposes = match self.admit_engagement_read(capability)? {
            Ok(purposes) => purposes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.engagements(&purposes))?,
        ))
    }

    /// The summary of uncorrected misstatements of `engagement` (plan
    /// §11.12): its uncorrected proposals' and the out-of-period corrections'
    /// effects by line, in the engagement's unit, against the stated
    /// parameters. `None` when there is no such engagement.
    pub fn uncorrected_misstatements(
        &self,
        capability: &fa_policy::Capability,
        engagement: &str,
    ) -> Outcome<Option<fa_journal::UncorrectedSummary>> {
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(self
            .uncorrected_inputs(&scope.purposes, engagement)?
            .map(|inputs| inputs.summary)))
    }

    /// Reconstruct each engagement in the bounded ancestry once. Every
    /// ancestor's own out-of-period corrections affect its rollover only;
    /// only unresolved source proposals continue into the next engagement.
    fn uncorrected_inputs(
        &self,
        purposes: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<UncorrectedInputs>, BookError> {
        let Some(mut chain) = with_store!(&self.store, core => core.uncorrected_engagement_chain(
            purposes, engagement,
        ))?
        else {
            return Ok(None);
        };
        let view = chain.pop().ok_or_else(|| {
            BookError::Kernel(fa_journal::KernelError::Corrupt(
                "an engagement's SUD source ancestry is empty".into(),
            ))
        })?;
        let types: std::collections::BTreeMap<u128, fa_model::AccountType> =
            with_store!(&self.store, core => core.accounts(purposes))?
                .into_iter()
                .map(|row| (row.vid.0, fa_model::AccountType(row.account_type)))
                .collect();
        let account_type = |vid: VId| types.get(&vid.0).copied();
        let mut prior_summary = None;
        let mut source_proposals = std::collections::BTreeMap::new();
        for source in chain {
            let corrections = with_store!(&self.store, core => core.out_of_period_corrections(
                purposes, &source.profile.scope_periods,
            ))?;
            prior_summary = Some(fa_journal::uncorrected_misstatements(
                &source,
                &corrections,
                prior_summary.as_ref(),
                account_type,
            )?);
            for proposal in source.proposals {
                source_proposals.insert(
                    fa_journal::CarryForwardSource {
                        engagement: source.vid,
                        ordinal: proposal.proposal.ordinal,
                    },
                    proposal.proposal,
                );
            }
        }
        let corrections = with_store!(&self.store, core => core.out_of_period_corrections(
            purposes, &view.profile.scope_periods,
        ))?;
        let summary = fa_journal::uncorrected_misstatements(
            &view,
            &corrections,
            prior_summary.as_ref(),
            account_type,
        )?;
        Ok(Some(UncorrectedInputs {
            view,
            corrections,
            source_proposals,
            summary,
        }))
    }

    /// The summary of uncorrected misstatements per statement line (plan
    /// §11.12, SAB 108): the uncorrected proposals' legs in the engagement's
    /// unit attributed to the lines of `income_statement` (the rollover
    /// method) and of `balance_sheet` (the iron curtain method), each a
    /// definition name `fa statement lint` takes. A definition that does not
    /// fit the chart and the roles its accounts hold (an account on no line or
    /// on several, a listed account missing, no role to place accounts by) is
    /// refused, naming the accounts and the lint to run.
    /// Out-of-period corrections are on the income statement, reversed. A
    /// carry-forward's turned-around items are on the income statement,
    /// reversed; its still-uncorrected items are on the balance sheet, their
    /// income legs on the equity account the book's closing routes (read
    /// under `capability` at the engagement's last scope day) send them to,
    /// since that income is in opening retained earnings by now; an income
    /// account with no route is refused, naming it.
    pub fn uncorrected_by_line(
        &self,
        engagement: &str,
        income_statement: &str,
        balance_sheet: &str,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<(crate::UncorrectedStatement, crate::UncorrectedStatement)>> {
        use fa_statements::StatementKind;
        let scope = match self.admit_whole_book_read(&self.root, capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(UncorrectedInputs {
            view,
            corrections,
            source_proposals,
            summary,
        }) = self.uncorrected_inputs(&scope.purposes, engagement)?
        else {
            return Ok(Ok(None));
        };
        let resolve = |name: &str, kind: StatementKind| {
            let definition = crate::statements::mapping_definition(name)?;
            if definition.kind == kind {
                Ok(definition)
            } else {
                Err(crate::statements::invalid(format!(
                    "`{name}` is a {} definition, not a {}",
                    definition.kind.name(),
                    kind.name()
                )))
            }
        };
        let income_definition = match resolve(income_statement, StatementKind::IncomeStatement) {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let balance_definition = match resolve(balance_sheet, StatementKind::BalanceSheet) {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let accounts = match self.chart_at(self.head_internal()?, capability)? {
            Ok(chart) => crate::statements::StatementChart::of(&chart),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let uncorrected: std::collections::BTreeSet<u32> =
            summary.items.iter().map(|item| item.ordinal).collect();
        let legs: Vec<(u128, fa_money::Side, i128)> = view
            .proposals
            .iter()
            .filter(|p| uncorrected.contains(&p.proposal.ordinal))
            .flat_map(|p| p.proposal.legs.iter())
            .filter(|leg| leg.amount.unit == view.profile.unit)
            .map(|leg| (leg.account.0, leg.side, leg.amount.mantissa))
            .collect();
        // An out-of-period correction misstates this period's income: the
        // rollover lines take its legs reversed. The period-end balance
        // sheet it corrected carries nothing for it.
        let mut rollover_legs: Vec<(u128, fa_money::Side, i128)> = corrections
            .iter()
            .flat_map(|c| c.legs.iter())
            .filter(|leg| leg.amount.unit == view.profile.unit)
            .map(|leg| (leg.account.0, leg.side.flipped(), leg.amount.mantissa))
            .chain(legs.iter().copied())
            .collect();
        let mut balance_legs = legs;
        if !summary.carried.is_empty() {
            match self.carried_lines(&view, &source_proposals, &summary, &accounts, capability)? {
                Ok((rollover, balance)) => {
                    rollover_legs.extend(rollover);
                    balance_legs.extend(balance);
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let roles = match self.account_roles(None, capability)? {
            Ok((_, roles)) => crate::statements::role_map(&roles),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let income = crate::statements::uncorrected_statement(
            &income_definition,
            &accounts,
            &roles,
            &rollover_legs,
        );
        Ok(income.and_then(|income| {
            crate::statements::uncorrected_statement(
                &balance_definition,
                &accounts,
                &roles,
                &balance_legs,
            )
            .map(|balance| Some((income, balance)))
        }))
    }

    /// The carried items' legs for the statement lines: a turned-around
    /// item's prior legs reversed for the income statement; a still-uncorrected
    /// item's prior legs for the balance sheet, each income leg moved to the
    /// equity account the closing routes in effect at the engagement's last
    /// scope day send its account to.
    #[allow(clippy::type_complexity)]
    fn carried_lines(
        &self,
        view: &fa_journal::EngagementView,
        source_proposals: &std::collections::BTreeMap<
            fa_journal::CarryForwardSource,
            fa_journal::ProposedAdjustment,
        >,
        summary: &fa_journal::UncorrectedSummary,
        accounts: &crate::statements::StatementChart,
        capability: &fa_policy::Capability,
    ) -> Outcome<(
        Vec<(u128, fa_money::Side, i128)>,
        Vec<(u128, fa_money::Side, i128)>,
    )> {
        let unit = view.profile.unit;
        let last_day = view
            .profile
            .scope_periods
            .iter()
            .filter_map(|code| fa_journal::policy::calendar_period(self.context(), code))
            .map(|period| period.end)
            .max()
            .and_then(|end| end.0.checked_sub(1).map(DateDay))
            .ok_or_else(|| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "engagement `{}` has no scope period in the calendar",
                    view.profile.engagement
                )))
            })?;
        let routes = match self.closing_routes_at(last_day, None, capability)? {
            Ok(routes) => routes.map(|r| r.routes).unwrap_or_default(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let income_type = |id: u128| {
            accounts.account(id).is_some_and(|a| {
                a.account_type == fa_model::AccountType::REVENUE.0
                    || a.account_type == fa_model::AccountType::EXPENSE.0
            })
        };
        let mut rollover = Vec::new();
        let mut balance = Vec::new();
        for item in &summary.carried {
            let proposal = source_proposals.get(&item.source).ok_or_else(|| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "carried source proposal {:032x}:{} has no original legs in the SUD ancestry",
                    item.source.engagement.0, item.source.ordinal
                )))
            })?;
            let legs = proposal.legs.iter().filter(|leg| leg.amount.unit == unit);
            match item.carried {
                fa_journal::Carried::TurnedAround => rollover.extend(
                    legs.map(|leg| (leg.account.0, leg.side.flipped(), leg.amount.mantissa)),
                ),
                fa_journal::Carried::Uncorrected => {
                    for leg in legs {
                        let account = if income_type(leg.account.0) {
                            match routes.get(&leg.account) {
                                Some(equity) => equity.0,
                                None => {
                                    let code = accounts.account(leg.account.0).map_or_else(
                                        || format!("{:032x}", leg.account.0),
                                        |a| a.code.clone(),
                                    );
                                    return Ok(Err(fa_journal::Refusal::new(
                                        fa_journal::refusal::code::STRUCTURE,
                                        fa_journal::exit::USAGE,
                                        format!(
                                            "carried source proposal {:032x}:{} names income account `{code}`, which no closing route sends to equity at {}: its prior income is in opening retained earnings, and the balance sheet lines need that account",
                                            item.source.engagement.0,
                                            item.source.ordinal,
                                            last_day.render()
                                        ),
                                        "plan §11.12 (SAB 108 iron curtain), §7.5 (closing routes)",
                                        format!(
                                            "journal the routes with `fa close map --route {code}:<equity code>... --effective-from <date> --key <key>`"
                                        ),
                                    )));
                                }
                            }
                        } else {
                            leg.account.0
                        };
                        balance.push((account, leg.side, leg.amount.mantissa));
                    }
                }
                fa_journal::Carried::Corrected => {}
            }
        }
        Ok(Ok((rollover, balance)))
    }

    /// Fork the scenario `name` over the trunk prefix at `fork.at` (the head
    /// when absent): plan §15.2, Appendix B `ForkScenario`, fa-k07b.
    pub fn open_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        self.open_scenario_with_rule(
            capability,
            name,
            fork,
            fa_journal::scenario::ScenarioPeriodRule::AsRecorded,
            effective_date,
            description,
        )
    }

    /// Fork the scenario `name` with an explicit period-state rule (`fa-r8zg.39`).
    pub fn open_scenario_with_rule(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        period_rule: fa_journal::scenario::ScenarioPeriodRule,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_scenario_with_rule(
            &purposes, capability, name, fork, period_rule, effective_date, description,
        )))
    }

    /// Recorded trunk period states at `at` for every period ending on or
    /// after `from`, for a capability with whole-book Read reach at `at`.
    pub fn recorded_period_states_at(
        &self,
        capability: &fa_journal::Capability,
        at: CommitSeq,
        from: DateDay,
    ) -> Outcome<Vec<(String, fa_time::PeriodState)>> {
        match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope.recorded_period_states_at(at, from),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// [`Self::recorded_period_states_at`] for a scenario's own
    /// materialization, whose caller is already admitted.
    pub(crate) fn recorded_period_states_internal(
        &self,
        at: CommitSeq,
        from: DateDay,
    ) -> Result<Vec<(String, fa_time::PeriodState)>, BookError> {
        with_store!(&self.store, core => core.recorded_period_states_at(&self.purposes(), at, from))
    }

    /// Fork the receivership (plan §15.6 "The trustee or receiver takes
    /// over", fa-k07b): admitted on `receivership`, `hold` and `post` before
    /// anything is read; then a book-scope legal hold over everything
    /// recorded through the appointment sequence `at` (the head when absent)
    /// on the order `authority`, and the `receivership` scenario forked at
    /// that sequence with the order as its assumption document. The estate
    /// posts in it with `--scenario receivership` until substrate branches
    /// land (Appendix H R-BR).
    pub fn fork_receivership(
        &mut self,
        capability: fa_journal::Capability,
        authority: fa_model::Oid,
        at: Option<CommitSeq>,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ReceivershipForked> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.fork_receivership(
            &purposes, capability, authority, at, effective_date, description,
        )))
    }

    /// Admit `capability` to change the REA schema (party, instrument, legal
    /// entity, external id, identifiers) before the change reads anything
    /// (doctrine 8).
    pub fn admit_rea_change(
        &self,
        principal_ref: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_rea_change(&self.purposes(), principal_ref, capability))
    }

    /// Admit `capability` to run an intent in a scenario, before the scenario
    /// is read or materialized (doctrine 8).
    pub fn admit_scenario_plan(&self, capability: &fa_journal::Capability) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_scenario_plan(&self.purposes(), capability))
    }

    /// Admit `intent` into the scenario `name` before anything is rehearsed
    /// for it (doctrine 8): every check of the Plan record but the write.
    /// `Some` is the recorded outcome of an identical retry.
    pub fn admit_scenario_intent(
        &self,
        name: &str,
        intent: &fa_journal::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        with_store!(&self.store, core => core.admit_scenario_intent(&self.purposes(), name, intent, capability))
    }

    /// Admit current authority over each candidate before a typed command
    /// observes scenario history. This checks neither scenario ownership,
    /// state, membership nor intent positions and does not authorize a Plan
    /// publication; the complete single-intent or batch writer checks those.
    pub fn admit_scenario_candidates(
        &self,
        name: &str,
        intents: &[fa_journal::PostIntent],
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_scenario_candidates(
            &self.purposes(), name, intents, capability,
        ))
    }

    /// Admit a complete scenario operation before observing or replaying its
    /// history. An exact retry returns the original complete group receipt.
    pub fn admit_scenario_batch(
        &self,
        name: &str,
        batch: &fa_journal::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        with_store!(&self.store, core => core.admit_scenario_batch(
            &self.purposes(), name, batch, capability,
        ))
    }

    pub(crate) fn record_scenario_batch(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_scenario_batch(
            &purposes, capability, name, batch,
        )))
    }

    /// Journal `intent` into the open scenario `name` without rehearsing it.
    /// Crate-private: [`Book::run_in_scenario`] is the public path, which
    /// rehearses on the materialization first.
    pub(crate) fn record_scenario_intent(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_scenario_intent(
            &purposes, capability, name, intent,
        )))
    }

    /// Discard the open scenario `name`; nothing is deleted.
    pub fn discard_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.discard_scenario(
            &purposes, capability, name, effective_date, description,
        )))
    }

    /// The scenario `name` as its records state it, under current whole-book Read authority.
    pub fn scenario(
        &self,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::ScenarioView>> {
        with_store!(&self.store, core => core.scenario(&self.purposes(), capability, name))
    }

    pub(crate) fn scenario_internal(
        &self,
        name: &str,
    ) -> Result<Option<fa_journal::ScenarioView>, BookError> {
        with_store!(&self.store, core => core.scenario_internal(&self.purposes(), name))
    }

    /// Every scenario of the book, under current whole-book Read authority.
    pub fn scenarios(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ScenarioView>> {
        with_store!(&self.store, core => core.scenarios(&self.purposes(), capability))
    }
}
