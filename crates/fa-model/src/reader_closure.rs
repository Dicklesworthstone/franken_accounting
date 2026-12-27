//! Closed compile-time reader-closure contract (bead `fa-r8zg.21`).
//!
//! Every admitted entry proposal maps via one total function
//! [`classify_proposal`] to a closed [`EntryShape`], and every
//! [`RegisteredReader`] declares [`ReaderSupport`] (`Supported` or
//! `Refuses(registered_refusal_id)`) via an exhaustive `match` over every
//! [`EntryShape`] variant with ZERO wildcard (`_ =>`) arms.
//!
//! Adding a new [`EntryShape`] fails to compile in every reader until an
//! explicit support/refusal decision is recorded; `scripts/doctrine_check.sh`
//! (`no-reader-closure-wildcard`) rejects any wildcard arm in these matches.

use std::collections::BTreeSet;

use fa_money::UnitId;

use crate::entry::{
    ControlPayload, EntryClass, EntryPayload, INTERCOMPANY_PAIRS_EXTENSION, LOT_DISPOSAL_EXTENSION,
    RECURRING_SCHEDULE_EXTENSION,
};
use crate::ids::LEGAL_ENTITY_DIMENSION;
use crate::intercompany::IntercompanyPairs;
use crate::unit::SCHEMA_CHANGE_UNIT_REGISTER;

/// `ControlPayload::CapabilityEvent.kind` wire tag for capability issuance.
pub const CAPABILITY_EVENT_ISSUE: u8 = 0;

/// `ControlPayload::CapabilityEvent.kind` wire tag for capability revocation.
pub const CAPABILITY_EVENT_REVOKE: u8 = 1;

/// `ControlPayload::SchemaChange.kind` wire tag for principal signing-key registration.
pub const SCHEMA_CHANGE_PRINCIPAL_KEY: u16 = 24;

/// `ControlPayload::SchemaChange.kind` wire tag for principal signing-key retirement.
pub const SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT: u16 = 27;

/// `ControlPayload::SchemaChange.kind` wire tag for book-level external-evidence policy.
pub const SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY: u16 = 30;

/// `ControlPayload::SchemaChange.kind` wire tag for book-level `WitnessPolicy` (`TrustAnchorSet`).
pub const SCHEMA_CHANGE_WITNESS_POLICY: u16 = 31;

/// `ControlPayload::SchemaChange.kind` wire tag for a book's bank self-confirmation setting.
pub const SCHEMA_CHANGE_BANK_SELF_CONFIRMATION: u16 = 35;

/// Closed enumeration of every admitted journal entry shape across entry class,
/// unit family, functional valuation, intercompany pairs, entities,
/// settlements, lots, holds, migrations, and control stored-identity rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryShape {
    /// Ordinary monetary entry denominated strictly in the book's base unit.
    OriginalBaseUnit,
    /// Ordinary monetary entry with foreign-currency legs carrying verified functional `base_totals`.
    OriginalForeignValued,
    /// Ordinary monetary entry with foreign-currency legs without functional `base_totals`.
    OriginalForeignUnvalued,
    /// Monetary/quantity entry carrying commodity, share, or non-currency quantity units.
    OriginalQuantityOrCommodity,
    /// Entry carrying a post-cutover versioned unit (e.g. `EUR@v1` or `XAU@v1`).
    OriginalVersionedUnit,
    /// Intercompany entry carrying declared base-unit IC pairs.
    OriginalIntercompanyBasePair,
    /// Intercompany entry carrying declared foreign-currency FX-valued IC pairs (no difference leg).
    OriginalIntercompanyFxPair,
    /// Intercompany entry carrying declared FX-valued IC pairs with an explicit difference leg.
    OriginalIntercompanyFxPairWithDifferenceLeg,
    /// Multi-entity entry touching two or more distinct legal entities without declared IC pairs.
    OriginalMultiEntity,
    /// Entry carrying explicit settlement applications against prior open items.
    OriginalWithSettlement,
    /// Entry carrying lot-disposal extension legs.
    OriginalWithLotMovement,
    /// Adjusting, reclassification, allocation, revaluation, elimination, revision, restatement, or PPA entry.
    AdjustingOrReclass,
    /// Reversal or replacement entry carrying supersession links.
    ReversalOrSupersession,
    /// Pending hold or hold resolution entry.
    PendingHoldOrResolution,
    /// Year-end closing entry.
    ClosingEntry,
    /// Migration entry in base unit or carrying verified functional `base_totals`.
    MigrationNativeOrValued,
    /// Migrated legacy foreign-currency entry carrying `base_totals: None`.
    MigrationForeignUnvalued,
    /// Period-transition, time-tick, or sweep control entry.
    ControlPeriodOrBook,
    /// Schedule (asset/recurring/reversal), rule, or migration/import/draft/scenario/production control.
    ControlScheduleOrRule,
    /// Unit registration or precision-version cutover `SchemaControl` entry.
    ControlUnitEvolution,
    /// `CapabilityEvent { kind: Issue }` control stored at `issuance_vid`.
    ControlCapabilityIssue,
    /// `CapabilityEvent { kind: Revoke }` control stored at `revocation_vid`.
    ControlCapabilityRevoke,
    /// `SchemaChange { kind: 24 }` principal key registration stored at `KeyGeneration::entry_vid`.
    ControlPrincipalKeyRegistration,
    /// `SchemaChange { kind: 27 }` principal key retirement stored at `KeyRetirement::entry_vid`.
    ControlPrincipalKeyRetirement,
    /// `SchemaChange { kind: 30 }` external evidence policy stored at its generation slot vid.
    ControlExternalEvidencePolicy,
    /// `SchemaChange { kind: 31 }` witness policy (`TrustAnchorSet`) stored at its generation slot vid.
    ControlWitnessPolicy,
    /// `SchemaChange { kind: 35 }` bank self-confirmation setting stored at its generation slot vid.
    ControlBankSelfConfirmation,
    /// Other policy, hold, principal-metadata, or authority control stored at ordinary key identity.
    ControlPolicyOrAuthorityOther,
    /// Supplemental evidence attachment / import-run / issuance control entry.
    ControlSupplementalEvidence,
}

impl EntryShape {
    /// Complete closed list of all [`EntryShape`] variants.
    pub const ALL: &'static [Self] = &[
        Self::OriginalBaseUnit,
        Self::OriginalForeignValued,
        Self::OriginalForeignUnvalued,
        Self::OriginalQuantityOrCommodity,
        Self::OriginalVersionedUnit,
        Self::OriginalIntercompanyBasePair,
        Self::OriginalIntercompanyFxPair,
        Self::OriginalIntercompanyFxPairWithDifferenceLeg,
        Self::OriginalMultiEntity,
        Self::OriginalWithSettlement,
        Self::OriginalWithLotMovement,
        Self::AdjustingOrReclass,
        Self::ReversalOrSupersession,
        Self::PendingHoldOrResolution,
        Self::ClosingEntry,
        Self::MigrationNativeOrValued,
        Self::MigrationForeignUnvalued,
        Self::ControlPeriodOrBook,
        Self::ControlScheduleOrRule,
        Self::ControlUnitEvolution,
        Self::ControlCapabilityIssue,
        Self::ControlCapabilityRevoke,
        Self::ControlPrincipalKeyRegistration,
        Self::ControlPrincipalKeyRetirement,
        Self::ControlExternalEvidencePolicy,
        Self::ControlWitnessPolicy,
        Self::ControlBankSelfConfirmation,
        Self::ControlPolicyOrAuthorityOther,
        Self::ControlSupplementalEvidence,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginalBaseUnit => "original_base_unit",
            Self::OriginalForeignValued => "original_foreign_valued",
            Self::OriginalForeignUnvalued => "original_foreign_unvalued",
            Self::OriginalQuantityOrCommodity => "original_quantity_or_commodity",
            Self::OriginalVersionedUnit => "original_versioned_unit",
            Self::OriginalIntercompanyBasePair => "original_intercompany_base_pair",
            Self::OriginalIntercompanyFxPair => "original_intercompany_fx_pair",
            Self::OriginalIntercompanyFxPairWithDifferenceLeg => {
                "original_intercompany_fx_pair_with_difference_leg"
            }
            Self::OriginalMultiEntity => "original_multi_entity",
            Self::OriginalWithSettlement => "original_with_settlement",
            Self::OriginalWithLotMovement => "original_with_lot_movement",
            Self::AdjustingOrReclass => "adjusting_or_reclass",
            Self::ReversalOrSupersession => "reversal_or_supersession",
            Self::PendingHoldOrResolution => "pending_hold_or_resolution",
            Self::ClosingEntry => "closing_entry",
            Self::MigrationNativeOrValued => "migration_native_or_valued",
            Self::MigrationForeignUnvalued => "migration_foreign_unvalued",
            Self::ControlPeriodOrBook => "control_period_or_book",
            Self::ControlScheduleOrRule => "control_schedule_or_rule",
            Self::ControlUnitEvolution => "control_unit_evolution",
            Self::ControlCapabilityIssue => "control_capability_issue",
            Self::ControlCapabilityRevoke => "control_capability_revoke",
            Self::ControlPrincipalKeyRegistration => "control_principal_key_registration",
            Self::ControlPrincipalKeyRetirement => "control_principal_key_retirement",
            Self::ControlExternalEvidencePolicy => "control_external_evidence_policy",
            Self::ControlWitnessPolicy => "control_witness_policy",
            Self::ControlBankSelfConfirmation => "control_bank_self_confirmation",
            Self::ControlPolicyOrAuthorityOther => "control_policy_or_authority_other",
            Self::ControlSupplementalEvidence => "control_supplemental_evidence",
        }
    }
}

/// Total classification of any admitted [`EntryPayload`] into its closed
/// [`EntryShape`]. Never panics and never returns `None`.
#[must_use]
pub fn classify_proposal(
    proposal: &EntryPayload,
    base_unit: UnitId,
    versioned_units: &[UnitId],
    quantity_units: &[UnitId],
) -> EntryShape {
    // 1. Control entries: split first by control payload / stored-identity rule
    //    so distinct slot-vid domains never hide behind one coarse bucket.
    if proposal.class.is_control() {
        if let Some(control) = &proposal.control {
            match control {
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_UNIT_REGISTER,
                    ..
                } => return EntryShape::ControlUnitEvolution,
                ControlPayload::CapabilityEvent {
                    kind: CAPABILITY_EVENT_ISSUE,
                    ..
                } => return EntryShape::ControlCapabilityIssue,
                ControlPayload::CapabilityEvent {
                    kind: CAPABILITY_EVENT_REVOKE,
                    ..
                } => return EntryShape::ControlCapabilityRevoke,
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
                    ..
                } => return EntryShape::ControlPrincipalKeyRegistration,
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
                    ..
                } => return EntryShape::ControlPrincipalKeyRetirement,
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
                    ..
                } => return EntryShape::ControlExternalEvidencePolicy,
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_WITNESS_POLICY,
                    ..
                } => return EntryShape::ControlWitnessPolicy,
                ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_BANK_SELF_CONFIRMATION,
                    ..
                } => return EntryShape::ControlBankSelfConfirmation,
                _ => {}
            }
        }
        if proposal.class == EntryClass::IMPORT_CONTROL
            || proposal.class == EntryClass::ISSUANCE_CONTROL
        {
            return EntryShape::ControlSupplementalEvidence;
        }
        if proposal.class == EntryClass::PERIOD_CONTROL
            || proposal.class == EntryClass::TIME_CONTROL
            || proposal.class == EntryClass::SWEEP_CONTROL
        {
            return EntryShape::ControlPeriodOrBook;
        }
        if proposal.class == EntryClass::POLICY_CONTROL
            || proposal.class == EntryClass::HOLD_CONTROL
        {
            return EntryShape::ControlPolicyOrAuthorityOther;
        }
        if proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == RECURRING_SCHEDULE_EXTENSION)
            || proposal.class == EntryClass::SCHEDULE_CONTROL
            || proposal.class == EntryClass::SCHEMA_CONTROL
            || proposal.class == EntryClass::MIGRATION_CONTROL
            || proposal.class == EntryClass::DRAFT_CONTROL
            || proposal.class == EntryClass::SCENARIO_CONTROL
            || proposal.class == EntryClass::PRODUCTION_CONTROL
            || proposal.class == EntryClass::ENGAGEMENT_CONTROL
            || proposal.class == EntryClass::CASE_CONTROL
            || proposal.class == EntryClass::CLOSE_CONTROL
        {
            return EntryShape::ControlScheduleOrRule;
        }
        return EntryShape::ControlPolicyOrAuthorityOther;
    }

    // 2. Non-Original monetary classes.
    if proposal.class == EntryClass::PENDING || proposal.class == EntryClass::RESOLUTION {
        return EntryShape::PendingHoldOrResolution;
    }
    if proposal.class == EntryClass::CLOSING {
        return EntryShape::ClosingEntry;
    }
    if proposal.class == EntryClass::MIGRATION {
        let has_foreign = proposal.legs.iter().any(|l| l.amount.unit != base_unit);
        return if has_foreign && proposal.base_totals.is_none() {
            EntryShape::MigrationForeignUnvalued
        } else {
            EntryShape::MigrationNativeOrValued
        };
    }
    if proposal.class == EntryClass::REVERSAL || proposal.class == EntryClass::REPLACEMENT {
        return EntryShape::ReversalOrSupersession;
    }
    if proposal.class == EntryClass::ADJUSTING
        || proposal.class == EntryClass::RECLASSIFICATION
        || proposal.class == EntryClass::ALLOCATION
        || proposal.class == EntryClass::REVALUATION
        || proposal.class == EntryClass::ELIMINATION
        || proposal.class == EntryClass::REVISION
        || proposal.class == EntryClass::RESTATEMENT
        || proposal.class == EntryClass::PRIOR_PERIOD_ADJUSTMENT
    {
        return EntryShape::AdjustingOrReclass;
    }

    // 3. Original monetary entries: classify by highest-interaction structural feature.
    if let Some((_, raw)) = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == INTERCOMPANY_PAIRS_EXTENSION)
    {
        if let Ok(pairs) = IntercompanyPairs::decode(raw) {
            let has_diff = pairs.pairs.iter().any(|p| p.difference_leg.is_some());
            let has_fx = proposal.legs.iter().any(|l| l.amount.unit != base_unit);
            if has_fx && has_diff {
                return EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg;
            }
            if has_fx {
                return EntryShape::OriginalIntercompanyFxPair;
            }
            return EntryShape::OriginalIntercompanyBasePair;
        }
        return EntryShape::OriginalIntercompanyBasePair;
    }
    if proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == LOT_DISPOSAL_EXTENSION)
    {
        return EntryShape::OriginalWithLotMovement;
    }
    if proposal.legs.iter().any(|l| !l.settles.is_empty()) {
        return EntryShape::OriginalWithSettlement;
    }
    if proposal
        .legs
        .iter()
        .any(|l| versioned_units.contains(&l.amount.unit))
    {
        return EntryShape::OriginalVersionedUnit;
    }
    if proposal
        .legs
        .iter()
        .any(|l| quantity_units.contains(&l.amount.unit))
    {
        return EntryShape::OriginalQuantityOrCommodity;
    }
    let entities: BTreeSet<_> = proposal
        .legs
        .iter()
        .filter_map(|l| {
            l.dimension_set
                .iter()
                .find_map(|(dim, val)| (*dim == LEGAL_ENTITY_DIMENSION).then_some(*val))
        })
        .collect();
    if entities.len() > 1 {
        return EntryShape::OriginalMultiEntity;
    }
    let has_foreign = proposal.legs.iter().any(|l| l.amount.unit != base_unit);
    if has_foreign {
        if proposal.base_totals.is_some()
            && proposal
                .legs
                .iter()
                .all(|l| l.amount.unit == base_unit || l.base_amount.is_some())
        {
            EntryShape::OriginalForeignValued
        } else {
            EntryShape::OriginalForeignUnvalued
        }
    } else {
        EntryShape::OriginalBaseUnit
    }
}

/// Declared contract for a `(RegisteredReader, EntryShape)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReaderSupport {
    /// Reader executes cleanly and produces a valid report/verification result.
    Supported,
    /// Reader refuses this shape with the named registered `FA-REF-*` refusal ID.
    Refuses(&'static str),
}

/// Closed enumeration matching every `[[reader]]` row in `registries/readers.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegisteredReader {
    TbNative,
    TbFunctional,
    TbActivity,
    TbSummary,
    StatementNative,
    StatementFunctional,
    StatementCustom,
    StatementEquityRollForward,
    StatementCashFlow,
    StatementRegulatorySchedule,
    ConsolidateNative,
    ConsolidateFunctional,
    GlAging,
    GlOpenItems,
    GlDetail,
    GlRollForward,
    ExplainBalance,
    ExplainEvidence,
    ExplainLineage,
    QueryRelations,
    RegistersMaterialize,
    RegistersVerify,
    VerifyBook,
    VerifyProjections,
    VerifyAccumulator,
    ClosePlan,
    CheckpointCreate,
    EvidenceBundleAndOfflineVerify,
    LanternSnapshot,
    GlExportFormats,
    ScenarioReplay,
    BankReconciliation,
}

impl RegisteredReader {
    /// Complete closed list of all registered readers, 1-to-1 with `registries/readers.toml`.
    pub const ALL: &'static [Self] = &[
        Self::TbNative,
        Self::TbFunctional,
        Self::TbActivity,
        Self::TbSummary,
        Self::StatementNative,
        Self::StatementFunctional,
        Self::StatementCustom,
        Self::StatementEquityRollForward,
        Self::StatementCashFlow,
        Self::StatementRegulatorySchedule,
        Self::ConsolidateNative,
        Self::ConsolidateFunctional,
        Self::GlAging,
        Self::GlOpenItems,
        Self::GlDetail,
        Self::GlRollForward,
        Self::ExplainBalance,
        Self::ExplainEvidence,
        Self::ExplainLineage,
        Self::QueryRelations,
        Self::RegistersMaterialize,
        Self::RegistersVerify,
        Self::VerifyBook,
        Self::VerifyProjections,
        Self::VerifyAccumulator,
        Self::ClosePlan,
        Self::CheckpointCreate,
        Self::EvidenceBundleAndOfflineVerify,
        Self::LanternSnapshot,
        Self::GlExportFormats,
        Self::ScenarioReplay,
        Self::BankReconciliation,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::TbNative => "tb_native",
            Self::TbFunctional => "tb_functional",
            Self::TbActivity => "tb_activity",
            Self::TbSummary => "tb_summary",
            Self::StatementNative => "statement_native",
            Self::StatementFunctional => "statement_functional",
            Self::StatementCustom => "statement_custom",
            Self::StatementEquityRollForward => "statement_equity_roll_forward",
            Self::StatementCashFlow => "statement_cash_flow",
            Self::StatementRegulatorySchedule => "statement_regulatory_schedule",
            Self::ConsolidateNative => "consolidate_native",
            Self::ConsolidateFunctional => "consolidate_functional",
            Self::GlAging => "gl_aging",
            Self::GlOpenItems => "gl_open_items",
            Self::GlDetail => "gl_detail",
            Self::GlRollForward => "gl_roll_forward",
            Self::ExplainBalance => "explain_balance",
            Self::ExplainEvidence => "explain_evidence",
            Self::ExplainLineage => "explain_lineage",
            Self::QueryRelations => "query_relations",
            Self::RegistersMaterialize => "registers_materialize",
            Self::RegistersVerify => "registers_verify",
            Self::VerifyBook => "verify_book",
            Self::VerifyProjections => "verify_projections",
            Self::VerifyAccumulator => "verify_accumulator",
            Self::ClosePlan => "close_plan",
            Self::CheckpointCreate => "checkpoint_create",
            Self::EvidenceBundleAndOfflineVerify => "evidence_bundle_and_offline_verify",
            Self::LanternSnapshot => "lantern_snapshot",
            Self::GlExportFormats => "gl_export_formats",
            Self::ScenarioReplay => "scenario_replay",
            Self::BankReconciliation => "bank_reconciliation",
        }
    }

    /// Declared support of `self` for every [`EntryShape`] variant (exhaustive,
    /// no wildcard arms; enforced by both rustc and `scripts/doctrine_check.sh`).
    #[must_use]
    pub const fn support(self, shape: EntryShape) -> ReaderSupport {
        match self {
            Self::TbNative => support_native_fold(shape),
            Self::TbFunctional => support_functional_fold(shape),
            Self::TbActivity => support_native_fold(shape),
            Self::TbSummary => support_native_fold(shape),
            Self::StatementNative => support_native_fold(shape),
            Self::StatementFunctional => support_functional_fold(shape),
            Self::StatementCustom => support_native_fold(shape),
            Self::StatementEquityRollForward => support_native_fold(shape),
            Self::StatementCashFlow => support_native_fold(shape),
            Self::StatementRegulatorySchedule => support_native_fold(shape),
            Self::ConsolidateNative => support_consolidation_native(shape),
            Self::ConsolidateFunctional => support_consolidation_functional(shape),
            Self::GlAging => support_native_fold(shape),
            Self::GlOpenItems => support_native_fold(shape),
            Self::GlDetail => support_native_fold(shape),
            Self::GlRollForward => support_native_fold(shape),
            Self::ExplainBalance => support_native_fold(shape),
            Self::ExplainEvidence => support_native_fold(shape),
            Self::ExplainLineage => support_native_fold(shape),
            Self::QueryRelations => support_native_fold(shape),
            Self::RegistersMaterialize => support_native_fold(shape),
            Self::RegistersVerify => support_native_fold(shape),
            Self::VerifyBook => support_native_fold(shape),
            Self::VerifyProjections => support_native_fold(shape),
            Self::VerifyAccumulator => support_native_fold(shape),
            Self::ClosePlan => support_close_plan(shape),
            Self::CheckpointCreate => support_native_fold(shape),
            Self::EvidenceBundleAndOfflineVerify => support_offline_bundle_and_report(shape),
            Self::LanternSnapshot => support_native_fold(shape),
            Self::GlExportFormats => support_gl_export(shape),
            Self::ScenarioReplay => support_scenario_replay(shape),
            Self::BankReconciliation => support_bank_reconciliation(shape),
        }
    }
}

/// Registered refusal code when a functional-only reader encounters an admitted
/// entry that holds foreign money without its value (`base_totals: None`) and
/// that no exact reversal cancels.
/// References `fa-journal`'s `FOREIGN_UNVALUED` (`FA-REF-222`).
#[must_use]
pub const fn refusal_unvalued_foreign() -> &'static str {
    "FA-REF-222"
}

/// Registered refusal code when an interop format cannot merge distinct unit
/// versions sharing one bare code.
/// References `fa-journal`'s `UNIT_SUPERSEDED` (`FA-REF-214`).
#[must_use]
pub(crate) const fn refusal_versioned_interop() -> &'static str {
    "FA-REF-214"
}

const fn support_native_fold(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

/// Declared support for offline `.fab` evidence bundles and `.far` certified
/// report / statement-trace bundles verified by `fa-verify`.
///
/// Each custom-slot authority/policy control (`ControlCapabilityIssue`,
/// `ControlCapabilityRevoke`, `ControlPrincipalKeyRegistration`,
/// `ControlPrincipalKeyRetirement`, `ControlExternalEvidencePolicy`,
/// `ControlWitnessPolicy`) is enumerated individually so offline trace
/// verification (`fa-verify report`) must verify every stored-identity domain
/// rather than silently lumping them into one coarse policy bucket.
const fn support_offline_bundle_and_report(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

const fn support_functional_fold(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

const fn support_consolidation_native(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

const fn support_consolidation_functional(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

const fn support_gl_export(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Refuses(refusal_versioned_interop()),
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

/// Year-end close (`prepare_year_end_close`, `verify_year_end_close`) reads
/// every nominal entry in the fiscal year. Party-tagged nominal legs (including
/// realized FX differences and revaluations) are supported under v4 (`fa-r8zg.31`),
/// and shares, hours and other quantities are named and left where they are
/// under v5 (`fa-r8zg.32`); unvalued foreign currency refuses with `FA-REF-222`.
const fn support_close_plan(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Refuses(refusal_unvalued_foreign()),
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

/// Counterfactual scenario replay materializes every admitted trunk entry shape
/// into an isolated scratch history without altering trunk.
const fn support_scenario_replay(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}

/// Bank matching and reconciliation read cash-account activity across any
/// admitted journal history.
const fn support_bank_reconciliation(shape: EntryShape) -> ReaderSupport {
    match shape {
        EntryShape::OriginalBaseUnit => ReaderSupport::Supported,
        EntryShape::OriginalForeignValued => ReaderSupport::Supported,
        EntryShape::OriginalForeignUnvalued => ReaderSupport::Supported,
        EntryShape::OriginalQuantityOrCommodity => ReaderSupport::Supported,
        EntryShape::OriginalVersionedUnit => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyBasePair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPair => ReaderSupport::Supported,
        EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg => ReaderSupport::Supported,
        EntryShape::OriginalMultiEntity => ReaderSupport::Supported,
        EntryShape::OriginalWithSettlement => ReaderSupport::Supported,
        EntryShape::OriginalWithLotMovement => ReaderSupport::Supported,
        EntryShape::AdjustingOrReclass => ReaderSupport::Supported,
        EntryShape::ReversalOrSupersession => ReaderSupport::Supported,
        EntryShape::PendingHoldOrResolution => ReaderSupport::Supported,
        EntryShape::ClosingEntry => ReaderSupport::Supported,
        EntryShape::MigrationNativeOrValued => ReaderSupport::Supported,
        EntryShape::MigrationForeignUnvalued => ReaderSupport::Supported,
        EntryShape::ControlPeriodOrBook => ReaderSupport::Supported,
        EntryShape::ControlScheduleOrRule => ReaderSupport::Supported,
        EntryShape::ControlUnitEvolution => ReaderSupport::Supported,
        EntryShape::ControlCapabilityIssue => ReaderSupport::Supported,
        EntryShape::ControlCapabilityRevoke => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRegistration => ReaderSupport::Supported,
        EntryShape::ControlPrincipalKeyRetirement => ReaderSupport::Supported,
        EntryShape::ControlExternalEvidencePolicy => ReaderSupport::Supported,
        EntryShape::ControlWitnessPolicy => ReaderSupport::Supported,
        EntryShape::ControlBankSelfConfirmation => ReaderSupport::Supported,
        EntryShape::ControlPolicyOrAuthorityOther => ReaderSupport::Supported,
        EntryShape::ControlSupplementalEvidence => ReaderSupport::Supported,
    }
}
