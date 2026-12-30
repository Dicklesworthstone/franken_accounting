//! FrankenAccounting — the embedded library (`fa`).
//!
//! [`Book`] creates and opens memory or persisted books on FrankenGraphDB,
//! installs charts, transitions periods, admits postings, folds historical
//! reports, and verifies derived registers. It also publishes signed entry
//! accumulator checkpoints under witness authority, recomputes their journal
//! prefixes, and produces evidence bundles with detached production receipts.
//! Checkpoints cover their recorded prefixes, not later postings.
//!
//! [`AsyncBook`] takes the caller's purpose contexts and filesystem; [`Book`]
//! supplies a production runtime and delegates to the same implementation.
//! Recorded time comes from the substrate's commit stream.
//! [`AsyncBook`] also folds historical open-item snapshots and effective-date
//! aging with explicit buckets; those projections are not certified reports.
//! Summary trial balances preserve historical chart membership, exact native
//! units and leaf drilldown under a current whole-book read capability.
//! [`SummaryCertificate`] composes a retained-history source certificate with
//! the root selector and exact summary output; AsyncBook can certify and replay
//! it under caller authority without publishing a journal object.
//! Trial balances, balance explanations and open items can carry retained-history
//! replay certificates binding the native reads, journal prefix, report selector,
//! historical account metadata, registries and exact output. Certificates may be
//! retained in the book and retrieved by their full content digest after reopen.
//! Typed posting intents can be rehearsed through the real kernel and
//! committed from an authenticated portable plan under current authority.
//! Their graph certificates are retained atomically with the resulting entry;
//! this slice requires an unchanged book sequence and existing approvals.
//! Explicit receivable/payable allocations can be prepared for approval and
//! rehearsed through that same kernel with [`SettlementPostRequest`]. The
//! unchanged portable plan supports atomic publication and exact retries.
//! [`SettlementGroupRequest`] prepares disjoint selections on multiple legs of
//! one complete entry; the kernel publishes all applications atomically.
//! [`SettlementReview`] preserves the sealed proposal and observed allocations
//! across approval publications and process restarts. Explicit revalidation
//! requires the same proposal and amounts; a review itself grants no authority.
//! [`Book::export_document_disclosure`] and its async counterpart export only
//! requested permitted chunks under current read/produce authority, retaining
//! the protected reader's governed redactions for offline membership checks.
//! [`Book::export_evidence_disclosure`] binds that protected export to an exact
//! journal entry and citation role, with its independent inclusion proof.
//! [`BalanceAllocationReview`] retains a journal-derived allocation
//! source selector and expectation together with the exact sealed proposal.
//! Its bounded transport survives process restarts without recreating a
//! trusted source observation or granting approval/posting authority.
//! [`CashFlowCertificate`] binds explicit cash classifications and exact output
//! to a retained native ledger closure. Replay checks current authority and the
//! recipient's independently selected fixed scope and classification inputs.
//! Existing draft intent logs can be rehearsed atomically for review.
//! [`DraftDiffCertificate`] binds their complete historical source and exact
//! balance comparison without promoting the draft or changing trunk (§15.2).

#![forbid(unsafe_code)]

// The shared fixtures name this crate from outside, as an integration test
// does; the crate's own tests include the same files.
#[cfg(test)]
extern crate self as fa;
#[cfg(test)]
#[path = "../tests/support/foreign_money.rs"]
pub(crate) mod foreign_money;
#[cfg(test)]
#[path = "../tests/support/signed_approval.rs"]
pub(crate) mod signed_approval;

pub mod access_log;
pub use access_log::{
    ACCESS_LOG_CERTIFICATE_FORMAT, ACCESS_LOG_OUTPUT_FORMAT, AccessLogCertificate,
    AccessLogCertificateStatus, AccessLogReport, AccessLogRequest, CertifiedAccessLog,
};
pub mod account_limit;
pub use account_limit::AccountLimitHistory;
pub mod account_role;
pub mod aging;
pub mod allocation_review;
pub mod asset_cost;
pub mod async_book;
pub mod balance_allocation;
pub mod balance_allocation_review;
pub mod bank;
pub mod book;
pub mod case_statements;
pub mod cash_flow_basis;
pub mod cash_flow_certificate;
pub mod cash_flow_policy;
pub mod cash_flow_policy_activation;
pub mod cash_flow_split;
pub mod certificate;
mod certificate_store;
pub mod clock;
pub mod close_rehearsal;
pub mod close_run;
pub mod consolidation;
pub mod coordinate;
pub mod custom_statement;
pub mod dimension;
pub mod disposal;
pub mod document_disclosure;
pub mod draft_review;
pub mod equity_certificate;
pub mod equity_diff;
pub mod evidence_disclosure;
pub mod external_subledger;
pub mod filing_tieout;
pub mod findings;
pub mod fiscal_audit;
pub mod functional_trial_balance;
pub mod fx;
pub mod fx_revaluation;
pub mod fx_translation;
pub mod general_ledger;
pub mod indirect_cash_flow;
pub mod intake;
pub mod interop;
pub mod ledger_diff;
pub mod lots_certificate;
pub mod matching;
pub mod outcome_recovery;
pub mod part370;
pub mod party_hold_workpaper;
pub mod plan_warnings;
pub mod procedure_certificate;
pub mod production;
pub mod projections;
pub mod proof;
pub mod query;
pub mod recurring;
mod rehearsal_status;
pub mod report_artifact;
pub mod roll_forward;
pub mod rule;
pub use party_hold_workpaper::{
    MAX_INTERPRETATION_BYTES, ObservedAccessTrailEntry, ObservedHeldSubject,
    PARTY_HOLD_WORKPAPER_DIGEST_DOMAIN, PartyHoldInterpretation, PartyHoldObservedFacts,
    PartyHoldReachRule, PartyHoldWorkpaper, PartyHoldWorkpaperSpec,
};
pub mod scenario;
pub mod scoped_activity;
pub use scoped_activity::{
    CertifiedScopedPeriodActivity, SCOPED_PERIOD_ACTIVITY_CERTIFICATE_FORMAT,
    SCOPED_PERIOD_ACTIVITY_OUTPUT_FORMAT, SCOPED_PERIOD_ACTIVITY_SCOPE_DOMAIN,
    ScopedPeriodActivityCertificate, ScopedPeriodActivityExpectation,
};
pub mod search;
pub mod settlement;
pub mod settlement_group;
pub mod settlement_group_review;
pub mod settlement_review;
pub mod statement_definition;
pub mod statement_diff;
pub mod statement_diff_workpaper;
pub mod statement_trace;
pub mod statements;
pub mod subledger;
pub mod summary;
pub mod summary_certificate;
pub mod upload;

#[cfg(test)]
mod period_history_tests;

pub use close_rehearsal::{
    BankInstrumentCoverageItem, CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT,
    CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT, CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT,
    CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT, CertifiedCloseRunRehearsal,
    CloseFinancialStatementRehearsal, CloseRunRehearsal, CloseRunRehearsalCertificate,
    CloseStatementRehearsal, CloseStatementSelection, CloseTaskRehearsal,
    CloseTaskRehearsalOutcome, MAX_CLOSE_REHEARSAL_STATEMENTS,
    MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
};
pub use close_run::{
    CloseRunExecution, CloseRunStop, CloseRunTransition, CompletedCloseReport,
    CompletedCloseStatement, CompletedCloseStatements, EquityRollForwardInclusion,
    ReviewedCloseAction, ReviewedCloseTask, StatementPackageOptions, may_name_reversals,
    reversal_reason,
};
pub use rehearsal_status::RehearsalCertificateStatus;

pub use aging::{
    AGING_CERTIFICATE_FORMAT, AGING_OUTPUT_FORMAT, AgedOpenItem, AgingAmounts, AgingBand,
    AgingBuckets, AgingCell, AgingCertificate, AgingReconciliation, AgingReconciliationCertificate,
    AgingReconciliationRequest, AgingReconciliationRow, AgingRequest, AgingTotal, CertifiedAging,
    CertifiedAgingReconciliation, CertifiedDueDateAging, CertifiedDueDateAgingReconciliation,
    DUE_DATE_AGING_CERTIFICATE_FORMAT, DUE_DATE_AGING_OUTPUT_FORMAT,
    DUE_DATE_AGING_RECONCILIATION_CERTIFICATE_FORMAT, DueDateAgedItem, DueDateAging,
    DueDateAgingCertificate, DueDateAgingReconciliation, DueDateAgingReconciliationCertificate,
    EffectiveDateAging, MAX_AGING_BUCKET_BOUNDS, MAX_AGING_CERTIFICATE_BYTES,
    MAX_AGING_RECONCILIATION_BYTES, OpenItemSnapshot, Unscheduled, UnscheduledItem,
};
pub use allocation_review::{AllocationReview, AllocationReviewError, MAX_ALLOCATION_REVIEW_BYTES};
pub use asset_cost::{
    AssetChargeBasis, AssetChargeRequest, AssetCostKind, AssetRegister, AssetRegisterRow,
    AssetScheduleRecorded, AssetScheduleRequest, AssetScheduleSpec, PeriodAssetCharges,
    PreparedAssetCharge, StoredAssetSchedule, asset_schedule_proposal,
};
pub use async_book::{AsyncBook, CAPABILITY_ISSUANCE_PLAN_FORMAT, CapabilityIssuancePlan};
pub use balance_allocation::{
    BalanceAllocationRequest, MAX_BALANCE_ALLOCATION_CONTRIBUTIONS, PreparedBalanceAllocation,
};
pub use balance_allocation_review::{BalanceAllocationReview, MAX_BALANCE_ALLOCATION_REVIEW_BYTES};
pub use bank::{
    BankConfirmationRequest, BankConfirmationStatus, BankDecisionRef, BankMatchConfirmation,
    BankMatchDecision, BankMatchHistory, BankMatchLineage, BankMatchRecorded, BankProposal,
    BankProposalLeg, BankProposalRecorded, BankProposalRequest, BankSelfConfirmationRecorded,
    BankStatusRequest, BankUnmatchRecorded, BankUnmatchRequest,
};
pub use book::{
    ApprovalSigningRequest, Book, BookError, BookKeys, BundleExtras, CertificationRequest,
    DocumentStanding, Entropy, Outcome, PLAN_BINDINGS, ProducedBundle, ReadScope, Replanned,
};
pub use case_statements::{
    CaseEquityComparisonSelection, CaseEquityDisclosureComparison, CaseStatementBasis,
    CaseStatementComparisonRequest, CaseStatementDiffRequest,
};
pub use cash_flow_basis::{
    CashFlowBasis, CashFlowBasisCertificate, CashFlowBasisDefinition, CashFlowBasisKind,
};
pub use cash_flow_certificate::{
    CASH_FLOW_CERTIFICATE_FORMAT, CashFlowCertificate, CertifiedCashFlow,
    MAX_CASH_FLOW_CERTIFICATE_BYTES,
};
pub use certificate::{
    CertificateStatus, CertificateSupersedingCase, CertifiedReport, CertifiedTrialBalance,
    CompletenessGrade, DOWNGRADED_CERTIFICATE_FORMAT, ExternalEvidenceDependency,
    FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT,
    FUNCTIONAL_DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT, FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT,
    FUNCTIONAL_TRIAL_BALANCE_OUTPUT_FORMAT, ReportCertificate, ReportOutput, ReportSelection,
    StatementMetadata, TrialBalanceSelection,
};
pub use certificate_store::{MAX_INLINE_CERTIFICATE_BYTES, RetainedCertificate};
pub use consolidation::{
    ADJUSTMENT_LAYER_ANCHOR_DOMAIN, ADJUSTMENT_LAYER_DOCUMENT_KIND, ADJUSTMENT_LAYER_MIME,
    AdjustmentLayerAnchored, AdjustmentLayerLeg, BOOK_TO_BOOK_BRIDGE_FORMAT, BOOK_TO_BOOK_TAG_KEY,
    BookKind, BookToBookBridge, BookToBookBridgeRow, BookToBookInput, BookToBookReasonCode,
    BookToBookReconciliation, BridgeExplanation, ConsolidationRange, ConsolidationRangeSelection,
    ConsolidationSpan, FunctionalConsolidation, GroupColumn, PortableParentBundle,
    ReplayedParentTrialBalance, decode_book_to_book_tag, encode_book_to_book_tag,
    reconcile_book_to_book,
};
pub use coordinate::{BookCoordinate, Coordinate, EffectiveSelector, SystemSelector};
pub use custom_statement::{CustomStatementReport, CustomStatementSelection};
pub use dimension::FunctionalDimensionTrialBalance;
pub use disposal::{
    LotDisposalPostRequest, LotPolicy, LotPolicyRecorded, LotPolicyRequest, PreparedLotDisposal,
    StoredLotPolicy, capitalized_lot_acquisition_legs,
};
pub use document_disclosure::{DisclosureAccess, DocumentDisclosureArtifact};
pub use draft_review::content::{
    DraftEffects, RecordedDocument, ReviewAttention, ReviewedDimension, ReviewedDocument,
    ReviewedEntry, ReviewedLeg, ReviewedText, evidence_visible,
};
pub use draft_review::{
    CertifiedDraftDiff, DRAFT_DIFF_CERTIFICATE_FORMAT, DRAFT_DIFF_OUTPUT_FORMAT, DraftDiff,
    DraftDiffCertificate, DraftDiffRow, MAX_DRAFT_DIFF_CERTIFICATE_BYTES, MAX_DRAFT_DIFF_ROWS,
};
pub use equity_certificate::{
    CertifiedEquityRollForward, EQUITY_CERTIFICATE_FORMAT, EQUITY_REPORT_FORMAT,
    EquityRollForwardCertificate, MAX_EQUITY_CERTIFICATE_BYTES,
};
pub use equity_diff::{
    CertifiedEquityRollForwardDiff, EQUITY_DIFF_CERTIFICATE_FORMAT, EQUITY_DIFF_OUTPUT_FORMAT,
    EQUITY_DIFF_REQUEST_FORMAT, EquityRollForwardDiff, EquityRollForwardDiffCertificate,
    EquityRollForwardDiffLine, EquityRollForwardDiffRequest, EquityRollForwardDiffUnit,
    MAX_EQUITY_DIFF_CERTIFICATE_BYTES, MAX_EQUITY_DIFF_REQUEST_BYTES,
};
pub use evidence_disclosure::{EvidenceDisclosureArtifact, EvidenceDisclosureRequest};
pub use external_subledger::{
    CertifiedExternalFeed, EXTERNAL_FEED_CERTIFICATE_FORMAT, EXTERNAL_FEED_REPORT_FORMAT,
    EXTERNAL_SUBLEDGER_DOCUMENT_KIND, EXTERNAL_SUBLEDGER_EVIDENCE_ROLE, EXTERNAL_SUBLEDGER_MIME,
    ExternalFeedCertificate, ExternalFeedContribution, ExternalFeedLeg, ExternalFeedReconciliation,
    ExternalFeedRequest, ExternalFeedRow, ExternalFeedTotal, ExternalSubledgerBatch,
    ExternalSubledgerDetail, ExternalSubledgerReconciliation, MAX_EXTERNAL_DETAIL_BYTES,
    MAX_EXTERNAL_DETAIL_ROWS, MAX_EXTERNAL_FEED_CERTIFICATE_BYTES, MAX_EXTERNAL_SUMMARY_LEGS,
};
pub use fa_docket::intake::{
    DerivedDocumentResult, ExternalToolOutcome, FocrConfig, FwConfig, extract_pdf_text_layer,
    run_focr_extraction, run_fw_extraction,
};
pub use fa_docket::search::{SearchHit, SearchIndexableRecord, SearchRecordId, SearchRecordKind};
pub use fa_intents::{
    BatchPlan, BatchPlanCertificate, IntentError, MAX_BATCH_BYTES, MAX_BATCH_PLAN_BYTES,
    MAX_PLAN_BYTES, MAX_REPLACEMENT_REVIEW_BYTES, MAX_SCHEMA_CONTROL_REVIEW_BYTES, PlanCertificate,
    PostBatch, PostIntent, PostPlan, ReplacementPlan, ReplacementReview, SchemaControlReview,
};
pub use fa_journal::chart::{ClosingRoutes, ClosingRoutesRecorded, ClosingRoutesRequest};
pub use fa_journal::closing::{
    ClosingRecord, ClosingResidual, PreparedYearEndClose, YearEndCloseRequest,
    YearEndCloseVerification,
};
pub use fa_journal::{
    AccountEffectivity, AccountLifecycleRecorded, ActiveExternalEvidencePolicy,
    ActiveRetentionPolicy, ActiveWitnessPolicy, AllocationPosting, AllocationTargetCell,
    ConnectorTranscriptProof, DocumentEvidenceSummary, DocumentProvenanceProof,
    EntryApprovalsHistoryVerification, EntryApprovalsVerification, EventRow, EvidenceExplanation,
    ExhibitMarkedOutcome, ExternalDocumentReference, ExternalEvidenceMode,
    ExternalEvidencePolicyActivated, ExternalEvidencePolicyActivationRequest,
    ExternalEvidencePolicyRecord, ExternalIdRow, InstantSelection, InstrumentRow, LegalEntityRow,
    LineageEdgeSummary, LineageEntrySummary, LineageReport, ManualAssertionSummary, NetPosition,
    NettingLaw, PartyRow, PeriodBalance, PeriodCheck, PeriodHistoryVerification,
    PeriodTransitionRecord, PeriodVerification, PrincipalRecorded, RETENTION_CADENCE_EXCEEDS_FLOOR,
    RETENTION_FLOOR_ACTIVE, RETENTION_POLICY_DOMAIN, RETENTION_POLICY_VERSION, ReaControlRecorded,
    ReaSnapshot, RecordedExhibit, RegisteredPrincipal, RelatedPartyHit, RelationshipRow,
    RetentionActivationRequest, RetentionFloor, RetentionPolicy, RetentionPolicyActivated,
    RetentionScope, RetentionVerification, ReviewedSummary, RevocationRequest, Revoked, Run,
    RunBody, RunChunk, RunControlRequest, RunControlled, RunMode, RunState,
    SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY, SCHEMA_CHANGE_WITNESS_POLICY, ScheduleVerification,
    SupplementSummary, ThirdPartySignatureProof, TieOut, TieOutLine, TrialBalanceLine,
    UploadRequest, UsageVerification, WITNESS_POLICY_DOMAIN, WitnessAnchor, WitnessPolicyActivated,
    WitnessPolicyActivationRequest, WitnessPolicyRecord, connector_transcript_digest,
    document_signature_message, external_evidence_policy_proposal,
    external_evidence_policy_slot_vid, witness_policy_proposal, witness_policy_slot_vid,
};
pub use fa_journal::{
    AddUnitRequest, UnitEvolutionState, UnitRegistered, UnitVersionCutoverRecord,
    VersionUnitRequest, active_unit_for_code_on, parse_amount_on, unit_versions_through,
};
pub use fa_lantern::conformal::{
    DetectorThresholdCard, E_VALUE_SCALE, EValueCalibrator, EbhFindingInput, EbhFindingOutcome,
    EbhFindingsCard, LabeledDetectorMetrics, SplitConformalBound, ThresholdCandidateEvaluation,
    WilsonIntervalBps, calibrate_detector_threshold, calibrate_findings_ebh,
    calibrate_split_conformal, conformal_e_value_scaled, wilson_interval_95_bps,
};
pub use fa_model::{
    EventKind, EventResource, EventSpec, Id128, InstrumentKind, InstrumentSpec, PartyKind,
    PartySpec, draft_branch, event_vid, instrument_vid, party_vid,
};
pub use fa_model::{
    SCHEMA_CHANGE_UNIT_REGISTER, ScaleConversionLaw, UnitEvolutionSpec, UnitVersionCutover,
};
pub use fa_money::allocation::{
    AllocationBracket, AllocationMethod, AllocationOutcome, AllocationRequest, AllocationTarget,
};
pub use fa_notary::checkpoint::signer_key_id;
pub use fa_notary::code as notary_code;
pub use fa_notary::sign::ed25519::check_public_key as check_ed25519_public_key;
pub use fa_notary::{
    AccumulatorVerification, BalanceRequest, BundleRequest, BundleScope, Checkpointed,
    CounselReview, Fre90211Certification, LeafKinds, ScopeRequest, SigningKey,
    Statement as AccumulatorStatement,
};
pub use fa_policy::{
    BenefitInterval, Capability, DECISION_CARD_DOMAIN, DecisionCandidate, DecisionCard,
    DecisionFeature, DecisionKind, DecisionPolicyRow, DecisionReason, DecisionReplayError, Op,
    PrincipalKind, PrincipalRecord, Profile, amounts_preserved, decide_lantern_threshold,
    decide_register_checkpoint_cadence, evaluate_decision,
};
pub use fa_query::{
    KnownAt as QueryKnownAt, Law as QueryLaw, MAX_STATEMENT_BYTES as MAX_QUERY_STATEMENT_BYTES,
    Native as NativeQuery, PROCEDURES as QUERY_PROCEDURES, ProcedureArgument as QueryArgument,
    Profiled as ProfiledQuery, Refusal as QueryProfileRefusal, Reported as QueryReported,
    Selection as QuerySelection, rewrite as compile_query,
};
pub use fa_registers::open_items::OpenItemsReport;
pub use fa_registers::{
    Advance, EntityCell, EntityCellKey, EntityFold, EntityVerification, LotDisposalPlan,
    LotDisposalRequest, LotDisposalSlice, LotItem, LotReliefEdge, LotsReport, RegisterEquals,
};
pub use fa_registers::{UnitVersionConversion, consolidate_trial_balance_unit_versions};
pub use fa_statements::cash_flow::{
    EquityActivityKind, EquityMovement, EquityRollForward, EquityRollForwardUnit,
};
pub use fa_statements::custom::{
    AccountSetExpr, CustomLineDefinition, CustomLineSource, CustomStatementDefinition,
    PresentationRoundingSpec, PresentedStatement, PresentedStatementLine, StatementLintReport,
    apply_presentation_rounding,
};
pub use fa_statements::markdown::{
    OpenItemIrRow, OpenItemsIrInput, RegisterIrInput, RegisterIrRow, StatementMarkdownIr,
    StatementRenderDefinition, TrialBalanceIrInput, TrialBalanceIrRow, UnitFormatSpec,
    render_open_items_ir, render_register_ir, render_restatement_diff_ir, render_statement_ir,
    render_trial_balance_ir,
};
pub use fa_statements::regulatory::{
    RegulatoryEditSet, RegulatoryScheduleDefinition, regulatory_edit_set, regulatory_edits,
};
pub use fa_statements::render::{
    FlowOfFundsEdge, FlowOfFundsExhibit, FlowOfFundsNode, FmdRenderReceipt, LineageDiagramEdge,
    LineageDiagramIr, LineageDiagramNode, LineageEdgeKind, StatementRenderFormat,
    format_utc_epoch_iso8601, invoke_fmd_render, render_flow_of_funds_diagram, render_html,
    render_lineage_diagram, render_pdf, render_pdfa, render_semantic_diff_html, render_svg,
    validate_pdfa2b,
};
pub use fa_statements::{
    AccountMapping, Column as StatementColumn, ExcludedQuantityUnit, Statement,
    StatementDefinition, StatementError, StatementKind, StatementLine,
};
pub use findings::{RecordedFindings, finding_run_vid, finding_vid};
pub use functional_trial_balance::{FunctionalTrialBalance, FunctionalTrialBalanceCell};
pub use fx::{
    CustomsBasis, FX_RATE_MIME, ForeignPrepaymentRequest, ForeignPurchaseRecognitionRequest,
    FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, FxSettlementDifference, FxSettlementItem,
    FxSettlementRequest, FxSettlementWithDifferencesRequest, MAX_FX_SETTLEMENT_ITEMS,
    PlannedForeignPrepayment, PlannedForeignPurchase, PreparedFxSettlement,
    PreparedFxSettlementGroup, PrepaymentApplication,
};
pub use fx_revaluation::{
    FxCloseInventory, FxCloseRateBinding, FxCloseScope, FxRevaluationRequest, FxRevaluationRoute,
    FxRevaluationRoutes, FxRevaluationRoutesRecorded, FxRevaluationRoutesRequest,
    PreparedFxRevaluation,
};
pub use fx_translation::{
    CtaRecyclingPlanSpec, CtaRollForwardSchedule, EquityLayerSpec, FxRemeasurementOutcome,
    FxRemeasurementRequest, FxTranslationOutcome, FxTranslationRequest, RemeasurementBasis,
    RemeasurementEntryPlanSpec, RemeasurementInputLine, RemeasurementLineResult,
    RemeasurementRunResult, TranslatedStatement, TranslationInputLine, TranslationItemKind,
    TranslationLineResult, plan_cta_deconsolidation_recycling, plan_remeasurement_entry,
    remeasure_temporal, translate_current_rate, verify_remeasurement_certificate,
    verify_translation_certificate,
};
pub use general_ledger::{
    CASH_FLOW_FORMAT, CashFlow, CashFlowActivity, CashFlowAssignment, CashFlowDefinition,
    CashFlowSection, CashFlowUnit, CertifiedGeneralLedger, GENERAL_LEDGER_FORMAT,
    GENERAL_LEDGER_WORKPAPER_FORMAT, GeneralLedger, GeneralLedgerCell, GeneralLedgerLine,
    MAX_GENERAL_LEDGER_BYTES, MAX_GENERAL_LEDGER_CELLS, MAX_GENERAL_LEDGER_LINES,
};
pub use indirect_cash_flow::{
    AdjustmentCategory, AdjustmentSign, CertifiedIndirectCashFlow,
    INDIRECT_CASH_FLOW_CERTIFICATE_FORMAT, INDIRECT_CASH_FLOW_CERTIFICATE_FORMAT_V2,
    INDIRECT_CASH_FLOW_FORMAT, INDIRECT_CASH_FLOW_FORMAT_V2, IndirectCashFlow,
    IndirectCashFlowAdjustment, IndirectCashFlowCertificate, IndirectCashFlowContribution,
    IndirectCashFlowDefinition, IndirectCashFlowRequest, IndirectCashFlowUnit,
    MAX_INDIRECT_CASH_FLOW_BYTES, MAX_INDIRECT_CASH_FLOW_CERTIFICATE_BYTES,
};
pub use intake::IntakeAction;
pub use ledger_diff::{LedgerDiff, RecordedEntry, TrialBalanceChange};
pub use lots_certificate::{
    CertifiedLots, LOTS_CERTIFICATE_FORMAT, LOTS_CERTIFICATE_FORMAT_V2, LOTS_OUTPUT_FORMAT,
    LOTS_OUTPUT_FORMAT_V2, LotsCertificate, LotsRequest, MAX_LOTS_CERTIFICATE_BYTES, MAX_LOTS_ROWS,
    lots_output_bytes,
};
pub use outcome_recovery::{OutcomeRebuild, OutcomeRebuildPreview, PreparedOutcomeRebuild};
pub use plan_warnings::{
    PlanDecisionCard, PlanWarning, PlanWarningKind, PlanWarnings, SimilarMember, member_ranges,
    possible_duplicate_refusal, similar_members_refusal,
};
pub use procedure_certificate::{
    BANK_PROCEDURE_CERTIFICATE_FORMAT, CERTIFIABLE_PROCEDURES, CertifiedProcedure,
    KITING_PROCEDURE_CERTIFICATE_FORMAT, MAX_PROCEDURE_CERTIFICATE_BYTES,
    PROCEDURE_CERTIFICATE_FORMAT, PROCEDURE_OUTPUT_FORMAT, ProcedureCertificate,
    ProcedureCertificateStatus, ProcedureRequest,
};
pub use production::{
    BundleDelivery, DEFAULT_VOLUME as DEFAULT_PRODUCTION_VOLUME, PrivilegeClaims, PrivilegeEntry,
    ProductionVolume,
};
pub use projections::{PreparedProjectionRebuild, ProjectionRebuild};
pub use proof::{
    MAX_PROOF_BYTES, ProofArtifact, ProofKind, ProofRequest, SuffixArtifact, SuffixRequest,
    WitnessRequest, Witnessed,
};
pub use query::{
    CertifiedQuery, MAX_QUERY_ROWS, QUERY_CERTIFICATE_FORMAT, QUERY_CERTIFICATE_FORMAT_V2,
    QUERY_OUTPUT_FORMAT, QueryCell, QueryCertificate, QueryCertificateStatus, QueryRows,
    profile_refusal,
};
pub use recurring::{
    RecurringBatch, RecurringBlocked, RecurringHistory, RecurringPlan, RecurringReadWork,
    RecurringRecorded, RecurringSpec, RecurringView,
};
pub use report_artifact::{
    MAX_REPORT_ARTIFACT_BYTES, ReplayedReportArtifact, ReportArtifact, ReportArtifactExpectation,
    ReportArtifactFamily,
};
pub use roll_forward::{
    CertifiedRollForward, EquityRollForwardReport, EquityRollForwardRequest,
    MAX_ROLL_FORWARD_CERTIFICATE_BYTES, MAX_ROLL_FORWARD_WORKPAPER_BYTES,
    ROLL_FORWARD_CERTIFICATE_FORMAT, RollForward, RollForwardCertificate, RollForwardRequest,
};
pub use scenario::{
    CertifiedScenarioDiff, LEGACY_SCENARIO_DIFF_CERTIFICATE_FORMAT,
    NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD, NATIVE_ORIGINAL_ADDITIVE_METHOD,
    NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD, ProducedScenarioPackage,
    SCENARIO_CLAIM_CONDITIONAL_ARITHMETIC, SCENARIO_DIFF_CERTIFICATE_FORMAT,
    SCENARIO_DIFF_OUTPUT_FORMAT, SCENARIO_DIMENSION_HISTORY_FORMAT, SCENARIO_MATH_BUNDLE_FORMAT,
    SCENARIO_PACKAGE_FORMAT, SCENARIO_PACKAGE_REQUEST_FORMAT, SCENARIO_PRIVILEGE_MANIFEST_FORMAT,
    ScenarioBatchRun, ScenarioBook, ScenarioDiff, ScenarioDiffCertificate, ScenarioDiffRow,
    ScenarioPackageRequest, ScenarioPackageSpec, ScenarioPrivilegeManifest, ScenarioRun,
    WithheldFieldPin, disclosure_policy_digest, scenario_math_request,
    scenario_math_request_for_method, validate_scenario_package_spec,
};
pub use search::{SearchResults, SearchVerification, document_search_text};
pub use settlement::{PreparedSettlement, SettlementPostPlan, SettlementPostRequest};
pub use settlement_group::{
    MAX_SETTLEMENT_GROUP_LEGS, MAX_SETTLEMENT_GROUP_TARGETS, PreparedSettlementGroup,
    SettlementGroupPostPlan, SettlementGroupRequest, SettlementLegAllocation,
    SettlementLegSelection,
};
pub use settlement_group_review::{MAX_SETTLEMENT_GROUP_REVIEW_BYTES, SettlementGroupReview};
pub use settlement_review::{MAX_SETTLEMENT_REVIEW_BYTES, SettlementReview, SettlementReviewError};
pub use statement_diff::{
    CertifiedStatementDiff, MAX_STATEMENT_DIFF_CERTIFICATE_BYTES, StatementDiff,
    StatementDiffCertificate, StatementDiffRequest, StatementLineChange, StatementMappingChange,
};
pub use statement_diff_workpaper::{MAX_STATEMENT_DIFF_WORKPAPER_BYTES, StatementDiffWorkpaper};
pub use statement_trace::{
    CertifiedStatementTrace, CustomStatementTraceRequest, MAX_STATEMENT_TRACE_BYTES,
    MAX_STATEMENT_TRACE_CERTIFICATE_BYTES, MAX_STATEMENT_TRACE_PUBLICATIONS, StatementEntryEvent,
    StatementEntryLink, StatementPublication, StatementTrace, StatementTraceCertificate,
    StatementTraceRequest,
};
pub use statements::{
    AbsorbedAccount, CertifiedStatement, RegulatorySelection, StatementSelection, UncorrectedLine,
    UncorrectedStatement, statement_definition_kind,
};
pub use subledger::{
    CertifiedNativeSubledger, MAX_NATIVE_SUBLEDGER_CERTIFICATE_BYTES,
    NATIVE_SUBLEDGER_CERTIFICATE_FORMAT, NATIVE_SUBLEDGER_CERTIFICATE_FORMAT_V1,
    NATIVE_SUBLEDGER_REPORT_FORMAT, NativeSubledger, NativeSubledgerCertificate,
    NativeSubledgerKind, NativeSubledgerReconciliation, NativeSubledgerRecorded,
    NativeSubledgerRequest, NativeSubledgerRow, NativeSubledgerSpec, NativeSubledgerTotal,
};
pub use summary::{SummaryGroup, SummaryRequest, SummaryScope, SummaryTrialBalance};
pub use summary_certificate::{
    CertifiedSummaryTrialBalance, MAX_SUMMARY_CERTIFICATE_BYTES, SummaryCertificate,
    SummaryCertificateStatus,
};
