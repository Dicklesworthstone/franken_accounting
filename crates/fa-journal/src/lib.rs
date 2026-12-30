//! Folio — the posting kernel (plan §5, §7.3, §8.4).
//!
//! The kernel is a set of async functions over the substrate's `Database`
//! and the purpose-typed contexts it requires. It owns no runtime: the `fa`
//! facade drives it under asupersync and the daemon drives it under the lab
//! runtime. Every function here either commits exactly one substrate
//! transaction or refuses with a typed [`Refusal`] that names the law, the
//! cell, and the fix — a refusal is a value, never a panic and never a
//! partial write.
//!
//! Constitution honoured here (plan §1): recorded time is the commit sequence
//! the substrate assigns; the journal is append-only (no edit-in-place, no
//! void bit); period law is checked inside the transaction that reads the
//! period's state, so a post racing a close is a first-committer-wins
//! conflict; identities are derived, never allocated; a suggested residual leg
//! appears in a refusal, never in a commit.

#![forbid(unsafe_code)]

pub mod account_role;
pub mod acquisition_allocation;
pub mod adjustment_layer;
pub mod allocation;
mod application;
pub mod asset_cost;
pub mod attestation;
pub mod bank;
pub mod batch;
pub mod blob;
pub mod carrying;
pub mod case;
pub mod chart;
pub mod close_run;
pub mod closing;
pub mod custody;
pub mod dimension;
pub mod disposal;
pub mod draft;
pub mod engagement;
pub mod entity;
pub mod entry_approvals;
pub mod entry_history;
pub mod entry_storage;
pub mod evidence;
pub mod external_evidence_policy;
pub mod external_subledger;
pub mod finding_history;
pub mod fx;
pub mod fx_purchase;
pub mod genesis;
pub mod import;
mod intercompany;
pub mod issuance;
pub mod legal_hold;
pub mod limit;
pub mod migration;
pub mod object;
pub mod outcome;
pub mod period;
pub mod period_creation;
pub mod period_history;
pub mod plan;
pub mod policy;
pub mod post;
pub mod principal;
pub mod principal_key;
pub mod production;
pub mod projections;
pub mod proportional;
pub mod rea;
pub mod recurring;
pub mod redaction;
pub mod refusal;
mod register_capacity;
pub mod retention;
pub mod revaluation;
pub mod rows;
pub mod rule;
pub mod scenario;
pub mod schedule;
pub mod scratch;
pub mod subledger;
pub mod sweep;
pub mod temporal;
pub mod unit_evolution;
pub mod unvalued;
pub mod upload;
pub mod usage;
pub mod witness_policy;

// The signed-approval fixture is shared with the test targets and with the
// crates above, so it names this crate from outside.
#[cfg(test)]
extern crate self as fa_journal;
#[cfg(test)]
#[path = "../tests/support/signed_approval.rs"]
pub(crate) mod signed_approval;

pub use account_role::{
    AccountRoleControl, AccountRoleRecorded, AccountRoleSpec, AccountRoles, account_roles_at,
    record_account_role, role_control,
};
pub use acquisition_allocation::{
    AcquisitionAllocationControl, AcquisitionAllocationRecorded, AcquisitionAllocationSpec,
    AcquisitionComponent, SCHEMA_CHANGE_ACQUISITION_ALLOCATION, acquisition_allocations_at,
    active_allocations_by_link, record_acquisition_allocation,
};
pub use allocation::{AllocationPosting, AllocationTargetCell};
pub use attestation::{
    AttestationClaim, Attested, confirmation_received_by, confirmed_vid, exhibit_mark_vid,
    read_attestation, record_confirmation, record_manual_assertion, record_representation,
    record_review, represented_vid,
};
pub use batch::{
    BatchPosted, OutcomeBody, commit_batch_plan, outcome_vid, plan_batch, plan_batch_with_history,
    post_batch, post_batch_carrying, post_batch_with_crash, read_outcome, request_digest,
};
pub use blob::BlobStore;
pub use carrying::{
    CarryingOpenItem, FxSettlementDifference, FxSettlementRequest,
    FxSettlementWithDifferencesRequest, PreparedFxSettlement, open_item_carrying_at,
    prepare_fx_settlement, prepare_fx_settlement_with_differences, remaining_carrying_relief,
};
pub use case::{
    CaseApproval, CaseBody, CaseKind, CaseManifest, CaseMember, CaseRecorded, CaseRequest,
    CaseState, CaseTransition, CaseView, Determination, Disclosure, DisclosurePost, ManifestEntry,
    PostedEntry, Rehearsal, ValidatedDisclosureComparison, approve_case, case_manifest, close_case,
    derive_member, determine_case, disclose_case, list_cases, open_case, post_case,
    post_case_with_crash, posting_class, read_case, rehearse_case, validate_disclosure_comparison,
};
pub use chart::{
    AccountEffectivity, AccountLifecycleRecorded, ChartSnapshot, close_account,
    correct_account_side, open_account, promote_to_summary,
};
pub use close_run::{
    CloseRunDefinition, CloseRunView, CloseTaskAction, CloseTaskDefinition, CloseTaskReceipt,
    CloseTaskRecorded, CloseTaskRequest, CloseTaskView, close_run_status, create_close_run,
    execute_close_task, plan_close_task_transition,
};
pub use custody::{CustodyBody, CustodyEvent, CustodyMoved, custody_chain, transfer_custody};
pub use disposal::{
    LotDisposalRequest, PreparedLotDisposal, admit_draft_invoice_relief_request,
    capitalized_lot_acquisition_legs, prepare_invoice_with_lot_relief,
    prepare_invoice_with_lot_relief_in_draft, prepare_invoice_with_lot_relief_targets_in_draft,
    prepare_lot_disposal,
};
pub use draft::{
    DraftBody, DraftClosure, DraftPlanned, DraftPreview, DraftPreviewMember, DraftPromoted,
    DraftRecorded, DraftRehearsal, DraftRehearsalRequest, DraftRehearsalSource, DraftRequest,
    DraftSourceRecord, DraftState, DraftView, PlannedIntent, admit_promote, discard_draft,
    draft_entries, list_drafts, list_drafts_admitted, open_draft, plan_batch_into_draft,
    plan_correction_into_draft, plan_into_draft, preview_draft, promote_draft, read_draft,
    read_draft_admitted, rehearse_draft_into,
};
pub use engagement::{
    AdjustmentDecided, AdjustmentDecision, AdjustmentProposed, AdjustmentState, Carried,
    CarriedForward, CarriedItem, CarryForward, CarryForwardSource, CarryForwardView,
    CompletionView, DRAW_CONFIDENCES, DocumentationCompleted, DocumentationCompletion, DrawMethod,
    DrawRecorded, DrawView, EngagementKind, EngagementOpened, EngagementProcedureRun,
    EngagementProfile, EngagementRequest, EngagementState, EngagementView, FindingFiled,
    FindingInIndex, MAX_STATED_TAINTING, Materiality, OutOfPeriodCorrection, OutOfPeriodItem,
    ProcedureRunFiled, ProcedureRunInIndex, ProcedureRunOutcome, ProposalLeg, ProposalView,
    ProposedAdjustment, RecordedDecision, SampleDraw, StatementEffect, Uncorrected,
    UncorrectedItem, UncorrectedSummary, UntestedReason, WorkpaperConfirmation, WorkpaperFiled,
    WorkpaperRepresentation, WorkpaperView, carry_forward, carry_forward_qualified,
    chain_commitment_at, complete_documentation, decide_adjustment, file_finding,
    file_procedure_run, file_workpaper, list_engagements, open_engagement, prior_period_error,
    propose_adjustment, read_engagement, read_uncorrected_engagement_chain, record_draw,
    superseder_at, uncorrected_misstatements, with_prior_period_error,
};
pub use entry_approvals::{
    EntryApprovalsHistoryVerification, EntryApprovalsVerification, verify_entry_approvals,
    verify_entry_approvals_with_history,
};
pub use entry_history::{EntryHistoryVerification, verify_entry_history};
pub use evidence::{
    CONNECTOR_TRANSCRIPT_DOMAIN, ConnectorTranscriptProof, DOCUMENT_SIGNATURE_DOMAIN,
    DerivedExtractionInfo, DerivedFromDocumentSummary, Document, DocumentAdded,
    DocumentEvidenceSummary, DocumentProvenanceProof, DocumentRecord, EvidenceExplanation,
    ExternalDocumentReference, MAX_CONNECTOR_TRANSCRIPT_BYTES, ManualAssertionSummary,
    ReviewedSummary, Storage, SupplementSummary, ThirdPartySignatureProof, add_document,
    add_document_by_reference, add_document_external, connector_transcript_digest, document_record,
    document_signature_message, explain_entry_evidence, fetch_document, fetch_document_with,
    read_document,
};
pub use external_evidence_policy::{
    ActiveExternalEvidencePolicy, EXTERNAL_EVIDENCE_POLICY_DOMAIN,
    EXTERNAL_EVIDENCE_POLICY_VERSION, ExternalEvidenceMode, ExternalEvidencePolicyActivated,
    ExternalEvidencePolicyActivationRequest, ExternalEvidencePolicyRecord,
    MAX_EXTERNAL_EVIDENCE_POLICY_GENERATIONS, SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
    activate_external_evidence_policy, by_reference_policy_governing_at, external_evidence_policy,
    external_evidence_policy_at, external_evidence_policy_chain_at,
    external_evidence_policy_proposal, external_evidence_policy_slot_vid,
};
pub use fa_intents::{BatchPlan, BatchPlanCertificate, PostBatch, PostIntent, ReplacementPlan};
pub use fa_palimpsest::{
    LineageEdgeSummary, LineageEntrySummary, LineageReport, NetPosition, NettingLaw,
};
pub use fx::{
    FxConversionDrift, FxConversionVerification, FxLawId, FxRateDocument, FxRatePurpose,
    FxRateTerms, RATE_DOCUMENT_KIND, RATE_EVIDENCE_ROLE, fx_law_oid, is_registered_fx_law_oid,
    plan_realized_fx_settlement, plan_revaluation, value_proposal, verify_fx_conversions,
};
pub use fx_purchase::{
    CustomsBasis, ForeignPrepaymentRequest, ForeignPurchaseRecognitionRequest,
    PlannedForeignPrepayment, PlannedForeignPurchase, PrepaymentApplication, derive_customs_basis,
    plan_foreign_prepayment, plan_foreign_purchase_recognition,
};
pub use genesis::{
    AccountSpec, BookContext, BookSpec, ChartInstalled, LegalEntitySpec, TimeZonePolicy,
    UnitPolicy, check_entity_functional_unit, create_book, create_periods, install_chart,
    install_chart_undated,
};
pub use import::{
    DerivedExtractionMetadata, ExtractionMethod, ImportRecorded, ImportRequest, RunReceipt,
    decode_derivation, decode_extraction_derivation, document_sources, encode_derivation,
    encode_extraction_derivation, import_run, verify_receipt, verify_receipt_in,
};
pub use issuance::{
    IssuancePlan, IssuanceRecord, IssuedTo, StatementIssuance, StatementsIssued, first_issuance,
    first_issued_to, issuances, issue_statements, list_issuances, plan_issuance,
};
pub use legal_hold::{
    ClosurePath, ClosureStep, HoldCoverage, HoldReach, LegalHold, LegalHoldPlaced,
    LegalHoldReleased, LegalHoldRequest, PARTY_HOLD_RULE_NAME, PARTY_HOLD_RULE_VERSION,
    PartyBankLineCitation, PartyClosure, PartyHoldScope, PartyHoldSpec, PartyHoldSummary, Pinned,
    ReleasePlan, active_legal_holds, active_legal_holds_at, party_hold_cell_vid, place_legal_hold,
    plan_release, read_legal_hold, release_legal_hold, resolve_party_closure_at,
    resolve_party_selector,
};
pub use limit::{
    BalanceLimit, Balanced, LimitCell, LimitScope, balancing_proposal, cell_account,
    limit_cell_vid, period_cell_vid, post_balancing,
};
pub use migration::{
    PeriodBalance, Run, RunBody, RunChunk, RunControlRequest, RunControlled, RunMode, RunState,
    TieOut, TieOutLine, TrialBalanceLine, open_proposal, open_run, plan_run_transition,
    rehearse_chunk, run_entries, tie_out, transition_run, visible_at,
};
pub use outcome::{
    DurableRefusal, OutcomeRebuild, OutcomeRebuildPreview, PostOutcome, PreparedOutcomeRebuild,
    post_recording_refusal, post_recording_refusal_with_crash, prepare_outcome_rebuild,
    publish_outcome_rebuild, read_durable_refusal,
};
pub use period::{
    OpeningEffects, OriginallyReported, PeriodCheck, PeriodTransitionRecord, PeriodVerification,
    PreparedTransition, ReportedBasis, TransitionPlan, Transitioned, originally_reported,
    period_transitions, plan_case_reopen, plan_open_transition, plan_transition,
    prepare_transition, transition_name, transition_period, transition_planned,
    transition_proposal, verify_periods, verify_periods_and_approvals,
};
pub use period_history::{PeriodHistoryVerification, verify_periods_with_history};
pub use plan::{
    commit_plan, commit_replacement_plan, plan_certificate_vid, plan_post, plan_post_with_history,
    plan_replacement, plan_replacement_with_history, rehearse_manual_assertion,
};
pub use policy::{
    ActivationRequest, ApprovalRequest, ApprovalsJudged, Approved, IssuanceRequest, Issued,
    IssuedCapability, PolicyActivated, RevocationRequest, Revoked, SignedBy, activate_policy,
    activation_proposal, issuance_vid, issue_capability, list_issued, read_issued, record_approval,
    record_approval_for, record_scoped_approval, record_signed_approval,
    record_signed_approval_for, revoke_capability, security_policy_epoch,
};
pub use post::{
    Capability, CarriedHistory, DerivationBasis, PostPreparation, PostRequest, Posted,
    PreparedPost, admits_unit, decide_admissibility_cell, derivation_basis, explain_entry_lineage,
    post, post_carrying, post_replacement_pair, prepare_post, recorded_post, superseded_by,
};
pub use principal::{
    PrincipalRecorded, PrincipalRegistrationRequest, RegisteredPrincipal, SCHEMA_CHANGE_PRINCIPAL,
    current_principal, current_principal_at, principal_generation_vid, principal_vertex_vid,
    register_principal,
};
pub use principal_key::{
    KeyGeneration, KeyRegistered, PrincipalKeyRequest, principal_key_vid, read_principal_keys,
    register_principal_key,
};
pub use production::{
    BatesRange, ExhibitMarkedOutcome, Produced, ProducedDocument, ProducedRange, ProductionOpened,
    ProductionProfile, ProductionRequest, ProductionState, ProductionView, RecordedExhibit,
    RecordedRange, document_ranges, list_productions, mark_exhibit, open_production, produce,
    read_production,
};
pub use proportional::{PreparedProportionalPost, prepare_proportional_post};
pub use rea::{
    DIMENSION_KIND_PARTY, DepositProfileRow, EventRow, ExternalIdRow, InstrumentRow,
    LegalEntityRow, PartyRow, ReaControlRecorded, ReaSnapshot, RelatedPartyHit, RelationshipRow,
    bind_external_id, create_instrument, create_legal_entity, create_party, event_company,
    read_rea_at, record_deposit_profile, record_event, record_relationship, relationship_edge_id,
    update_party_identifiers,
};
pub use redaction::{
    DocumentRead, RedactedView, ViewChunk, ViewDerived, derive_redacted_view, read_document_for,
    read_document_for_with, redacted_view_vid,
};
pub use refusal::{FieldChange, KernelError, Locus, Refusal, RefusalDetail, Why, exit};
pub use register_capacity::CapacityHistory;
pub use retention::{
    ActiveRetentionPolicy, RETENTION_CADENCE_EXCEEDS_FLOOR, RETENTION_FLOOR_ACTIVE,
    RETENTION_POLICY_DOMAIN, RETENTION_POLICY_VERSION, RetentionActivationRequest, RetentionFloor,
    RetentionPolicy, RetentionPolicyActivated, RetentionScope, RetentionVerification,
    activate_retention_policy, active_retention_policies, check_checkpoint_cadence,
    check_erasure_retention_floor, retention_activation_proposal, retention_cell_vid,
    retention_cut, retention_policy_vid, verify_retention_policies,
};
pub use revaluation::{FxRevaluationRequest, PreparedFxRevaluation, prepare_fx_revaluation};
pub use rows::{AccountRow, PeriodRow};
pub use scenario::{
    RECEIVERSHIP, ReceivershipForked, ScenarioBody, ScenarioClosure, ScenarioFork,
    ScenarioRecorded, ScenarioRequest, ScenarioState, ScenarioView, discard_scenario,
    fork_receivership, list_scenarios, open_scenario, plan_into_scenario, read_scenario,
};
pub use schedule::{
    ClockWaitReason, DueReversal, ReversalBatch, ReversalStatus, Schedule, ScheduleVerification,
    clock_day, due_reversals, due_reversals_with_witness, reversal_schedules_status,
    reversals_left_out, sweep_reversals_batch, verify_schedules, with_auto_reverse,
};
pub use scratch::{SeqMap, SeqPair, replay_into};
pub use subledger::{
    NativeSubledger, NativeSubledgerKind, NativeSubledgerRecorded, NativeSubledgerSpec,
    create_native_subledger, native_subledger_vid, native_subledgers_at,
};
pub use sweep::{
    DueHold, IndexedHold, Op, Profile, SWEEP_INDEX_PAGE_SIZE, SweepBatch, SweepIndexPageMeta,
    SweepIndexState, SweepIndexVerification, SweepReadWitness, SweepRequest, Swept, Tick,
    TickRequest, Ticked, advance_sweep_index, due_holds, due_holds_with_witness, latest_tick,
    rebuild_sweep_index, record_tick, sweep, sweep_batch, sweep_batch_with_witness,
    verify_sweep_index,
};
pub use temporal::{InstantSelection, resolve_instant_at};
pub use unit_evolution::{
    AddUnitRequest, UnitEvolutionState, UnitRegistered, UnitVersionCutoverRecord,
    VersionUnitRequest, active_unit_for_code_on, add_unit, parse_amount_on, read_unit_evolution,
    read_unit_evolution_at, unit_versions_through, version_unit,
};
pub use upload::{
    PreparedUpload, UploadPreparation, UploadRequest, prepare_upload, upload_document,
    upload_verified_document, upload_verified_document_in_store,
};
pub use usage::{UsageCell, UsageDebit, UsageKey, UsageVerification, verify_usage};
pub use witness_policy::{
    ActiveWitnessPolicy, MAX_WITNESS_KEYS, MAX_WITNESS_POLICY_GENERATIONS,
    SCHEMA_CHANGE_WITNESS_POLICY, WITNESS_POLICY_DOMAIN, WITNESS_POLICY_VERSION, WitnessAnchor,
    WitnessPolicyActivated, WitnessPolicyActivationRequest, WitnessPolicyRecord,
    activate_witness_policy, witness_authorized_for_checkpoint, witness_policy, witness_policy_at,
    witness_policy_chain_at, witness_policy_proposal, witness_policy_slot_vid,
    witness_signer_key_id,
};

pub use projections::{ProjectionVerification, verify_projections};

/// Live thread-local substrate operation census for `fa-bench` kernel witnesses
/// (`fa-0hs4.23`). Inactive (`None`) on all ordinary production calls; active
/// only while an [`op_witness::OpWitnessGuard`] is held on the current thread.
pub mod op_witness {
    use core::cell::Cell;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RawOpCensus {
        pub point_reads: u32,
        pub witnesses: u32,
        pub vertex_scans: u32,
        pub scanned_rows: u32,
        pub edge_scans: u32,
        pub scanned_edges: u32,
        pub register_cell_touches: u32,
        pub verify_cells_checked: u32,
        pub verify_legs_folded: u32,
        pub snapshot_frontier_scans: u32,
        pub rows_hashed: u64,
        pub staged_bytes: u64,
    }

    impl RawOpCensus {
        /// Total rows examined across point lookups, vertex scans, and edge scans.
        #[must_use]
        pub fn rows_read(&self) -> u64 {
            u64::from(self.point_reads)
                .saturating_add(u64::from(self.scanned_rows))
                .saturating_add(u64::from(self.scanned_edges))
        }
    }

    thread_local! {
        static ACTIVE: Cell<Option<RawOpCensus>> = const { Cell::new(None) };
    }

    /// RAII scope that collects live substrate operation counts on the current thread.
    pub struct OpWitnessGuard {
        previous: Option<RawOpCensus>,
    }

    impl OpWitnessGuard {
        #[must_use]
        pub fn finish(mut self) -> RawOpCensus {
            let captured = ACTIVE.with(|slot| slot.replace(self.previous.take()));
            core::mem::forget(self);
            captured.unwrap_or_default()
        }
    }

    impl Drop for OpWitnessGuard {
        fn drop(&mut self) {
            let prev = self.previous;
            ACTIVE.with(|slot| slot.set(prev));
        }
    }

    #[must_use]
    pub fn begin() -> OpWitnessGuard {
        let previous = ACTIVE.with(|slot| slot.replace(Some(RawOpCensus::default())));
        OpWitnessGuard { previous }
    }

    /// Snapshot the active census without ending the current witness scope.
    #[must_use]
    pub fn snapshot() -> Option<RawOpCensus> {
        ACTIVE.with(Cell::get)
    }

    #[inline]
    pub fn record_rows_hashed(n: u64) {
        update(|c| c.rows_hashed = c.rows_hashed.saturating_add(n));
    }

    #[inline]
    pub fn record_staged_bytes(bytes: u64) {
        update(|c| c.staged_bytes = c.staged_bytes.saturating_add(bytes));
    }

    #[inline]
    fn update(f: impl FnOnce(&mut RawOpCensus)) {
        ACTIVE.with(|slot| {
            if let Some(mut census) = slot.get() {
                f(&mut census);
                slot.set(Some(census));
            }
        });
    }

    #[inline]
    pub fn record_point_read(n: u32) {
        update(|c| c.point_reads = c.point_reads.saturating_add(n));
    }

    #[inline]
    pub fn record_witness(n: u32) {
        update(|c| c.witnesses = c.witnesses.saturating_add(n));
    }

    #[inline]
    pub fn record_vertex_scan(rows: usize) {
        let rows_u32 = u32::try_from(rows).unwrap_or(u32::MAX);
        update(|c| {
            c.vertex_scans = c.vertex_scans.saturating_add(1);
            c.scanned_rows = c.scanned_rows.saturating_add(rows_u32);
        });
    }

    #[inline]
    pub fn record_edge_scan(edges: usize) {
        let edges_u32 = u32::try_from(edges).unwrap_or(u32::MAX);
        update(|c| {
            c.edge_scans = c.edge_scans.saturating_add(1);
            c.scanned_edges = c.scanned_edges.saturating_add(edges_u32);
        });
    }

    /// Count a historical point lookup, including an absent vertex or a read error.
    pub fn vertex_at<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        vid: fgdb_types::VId,
        at: fgdb_types::CommitSeq,
    ) -> Result<Option<fgdb::VertexRow>, fgdb::ReadError> {
        record_point_read(1);
        db.vertex_at(vid, at)
    }

    /// Count a point lookup through the transaction's staged view.
    pub fn txn_vertex<V: asupersync::fs::Vfs + Clone>(
        txn: &fgdb::WriteTxn,
        db: &fgdb::Database<V>,
        vid: fgdb_types::VId,
    ) -> Result<Option<fgdb::VertexRow>, fgdb::WriteTxnError> {
        record_point_read(1);
        txn.vertex(db, vid)
    }

    /// Metered full-book current vertex scan. Every call records both the scan
    /// invocation and the returned row count in the active census.
    pub fn vertices<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
    ) -> Result<Vec<fgdb::VertexRow>, fgdb::ReadError> {
        let rows = db.vertices()?;
        record_vertex_scan(rows.len());
        Ok(rows)
    }

    /// Metered full-book historical vertex scan at `at`.
    pub fn vertices_at<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        at: fgdb_types::CommitSeq,
    ) -> Result<Vec<fgdb::VertexRow>, fgdb::ReadError> {
        let rows = db.vertices_at(at)?;
        record_vertex_scan(rows.len());
        Ok(rows)
    }

    /// Read the transaction's staged overlay and retain its insertion and row
    /// witnesses. Charge the rows returned by that single transactional scan.
    pub fn txn_vertices<V: asupersync::fs::Vfs + Clone>(
        txn: &fgdb::WriteTxn,
        db: &fgdb::Database<V>,
    ) -> Result<Vec<fgdb::VertexRow>, fgdb::WriteTxnError> {
        let rows = txn.vertices(db)?;
        record_vertex_scan(rows.len());
        Ok(rows)
    }

    /// Metered full-book snapshot frontier read for analytical procedures.
    /// Records the full row scan (`vertex_scans`, `scanned_rows`) AND marks
    /// the frontier snapshot count (`snapshot_frontier_scans`) so the census
    /// exposes both the Appendix G frontier-read count and the true row count.
    pub fn snapshot_vertices_at<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        at: fgdb_types::CommitSeq,
    ) -> Result<Vec<fgdb::VertexRow>, fgdb::ReadError> {
        let rows = db.vertices_at(at)?;
        record_vertex_scan(rows.len());
        update(|c| c.snapshot_frontier_scans = c.snapshot_frontier_scans.saturating_add(1));
        Ok(rows)
    }

    /// Metered full-book current edge scan.
    pub fn edges<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
    ) -> Result<Vec<fgdb::EdgeRecord>, fgdb::ReadError> {
        let rows = db.edges()?;
        record_edge_scan(rows.len());
        Ok(rows)
    }

    /// Metered full-book historical edge scan at `at`.
    pub fn edges_at<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        at: fgdb_types::CommitSeq,
    ) -> Result<Vec<fgdb::EdgeRecord>, fgdb::ReadError> {
        let rows = db.edges_at(at)?;
        record_edge_scan(rows.len());
        Ok(rows)
    }

    /// Historical relation read. Charge all candidate statements examined,
    /// including statements that produce no visible edge at this frontier.
    pub fn edges_by_relation_at<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        relation: fgdb_delta_types::RelationId,
        at: fgdb_types::CommitSeq,
    ) -> Result<Vec<fgdb::EdgeRecord>, fgdb::ReadError> {
        let read = db.edges_by_relation_at(relation, at)?;
        record_edge_scan(read.candidate_edges);
        Ok(read.edges)
    }

    #[inline]
    pub fn record_register_cell_touch(cells: u32) {
        update(|c| c.register_cell_touches = c.register_cell_touches.saturating_add(cells));
    }

    #[inline]
    pub fn record_verify_cell_reads(cells_checked: u32, legs_folded: u32) {
        update(|c| {
            c.verify_cells_checked = c.verify_cells_checked.saturating_add(cells_checked);
            c.verify_legs_folded = c.verify_legs_folded.saturating_add(legs_folded);
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use asupersync::{Budget, runtime::RuntimeBuilder};
        use fgdb::{Database, DatabaseKeys, WriteBatch, WriteError, WriteTxnError};
        use fgdb_delta_types::RelationId;
        use fgdb_types::{DatabaseSecurityNamespaceId, PurposeContexts, VId};

        #[test]
        fn transactional_scan_charges_overlay_and_preserves_insertion_conflict() {
            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let cx = PurposeContexts::narrow_runtime_root(&root);
            runtime.block_on(async {
                let keys =
                    DatabaseKeys::new([1; 32], DatabaseSecurityNamespaceId([2; 32]), [3; 32]);
                let commit = cx.commit();
                let mut db = Database::open_memory(&commit, keys).await.unwrap();
                let mut txn = db.begin(&cx.txn()).unwrap();
                let census = begin();
                assert!(txn_vertices(&txn, &db).unwrap().is_empty());
                let mut staged = WriteBatch::new(RelationId(1));
                staged.create_vertex(VId(41), vec![], vec![]);
                txn.write(&mut db, staged).unwrap();
                let rows = txn_vertices(&txn, &db).unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].vid, VId(41));
                let raw = census.finish();
                assert_eq!((raw.vertex_scans, raw.scanned_rows), (2, 1));

                let mut winner = WriteBatch::new(RelationId(1));
                winner.create_vertex(VId(42), vec![], vec![]);
                db.write(&commit, winner).await.unwrap();
                assert!(matches!(
                    txn.finish(&mut db, &commit).await,
                    Err(WriteTxnError::Write(WriteError::FirstCommitterWins { .. }))
                ));
            });
        }
    }
}
