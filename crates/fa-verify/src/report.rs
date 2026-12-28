//! Independent recomputation of balances, statements, open items and aging (plan §13.3).
//!
//! Report bundles disclose the complete signed checkpoint prefix, including
//! every payload that derives its selectors. The verifier reconstructs the
//! certificate's older entries-only prefix, journaled chart and fiscal periods,
//! migration visibility, and pending resolutions before comparing every output
//! byte. Native database read attestations are retained, but are not an outsider
//! proof and never supply the arithmetic or metadata used here.
//!
//! Version 1 supports sequence-selected native trial balances and v4 native
//! statements using an independently supplied numeric unit universe. The latter
//! explicitly treats the definition and unit list as report parameters, not
//! authenticated registration or approval. Bundle version 2 carries the exact
//! registry closure and requires a recipient certificate pin or signed production
//! receipt to authenticate that definition and registry closure. Version 2 also
//! supports native v3 OpenItems and ExplainBalance with complete history and
//! historical account metadata. ExplainBalance also binds whole-period register
//! commitments and committed evidence/lineage under its fifth reason-code registry.
//! Effective-date AgingCertificate v1 wraps a complete v3 OpenItems source;
//! its cutoff is applied before settlement/reversal netting, and its outer
//! digest binds every age band and output row. AgingReconciliationCertificate v1
//! additionally binds an independently recomputed stock trial balance at the
//! same prefix and cutoff; nonzero per-unit differences are verified data.
//! DueDateAgingCertificate v1 independently decodes journaled maturity terms,
//! relieves the earliest installments, and retains every unscheduled open item.
//! Its reconciliation wrapper compares scheduled and unscheduled totals to the
//! same native stock fold and counts distinct original open items.
//! RollForwardCertificate v1 wraps a native as-of trial balance and recomputes
//! opening, every classified posted movement, closing and exact leg citations.
//! Direct CashFlowCertificate v1 further reproduces the complete general ledger,
//! per-entry gross cash turnover and selected native-unit stocks. Its policy
//! wrapper additionally derives every assignment from original counterpart legs
//! and explicit overrides; economic classification and approval are not judged.
//! Equity roll-forwards independently reproduce the complete equity/income
//! chart, owner movements, closing transfers and opening-to-closing identity.
//! Native statement comparisons replay both historical statements before
//! deriving every line delta and zero-balance chart mapping change. Both
//! sources retain one exact shared registry closure and selected definition.
//! Summary trial balances retain the complete native source and independently
//! reconstruct selected subtrees, zero-activity leaf coverage, historical
//! metadata and promoted-account balances under the outer certificate digest.
//! Native AR/AP reconciliations additionally reconstruct the journaled
//! designation and historical party identities, then compare every gross
//! posted/pending party and control column at a recipient-selected fixed
//! coordinate. Their exact six-document closure binds both original registry
//! commitments; this does not assert external-feed completeness or admission.
//! Native v2 trial balances, v3 reports and v4
//! statements can additionally prove their retained tick-bucket
//! selection from the complete TimeControl history. Migrated/genesis-policy
//! histories remain unsupported. Native v8
//! dimension trial balances reconstruct declarations and closes from the signed
//! journal, then fold only legs tagged with the authenticated value hierarchy.
//! They retain their version-1 transport and also accept version 2 with the
//! certificate's exact four-registry closure, authenticated by a recipient pin
//! or production receipt.
//! A filtered view need not balance across the selected legs. The scope is accounting
//! recomputation, not economic truth, source-document authenticity, journaled
//! registry activation, or database read attestations.
//!
//! Version 3 independently replays v10 functional trial balances and v5
//! functional balance sheets and income statements under direct
//! SpotClose/PeriodAverage, source-bound settlement carrying and aggregate
//! PeriodEndRevaluation laws with exact Rate bodies, signed intake receipts,
//! six registries and explicit Book parameters. Recipient pins or production
//! receipts authenticate those parameters; Book genesis is not proved.
//! Functional v13 dimension trial balances verify that same complete valuation
//! prefix before selecting tagged legs from the authenticated hierarchy. Their
//! projected cells can be one-sided; the original entries still must balance.
//! Functional statement comparisons retain both v5 sources in this same
//! transport. Each historical prefix is reconstructed independently, including
//! its exact original Rate subset, before every delta and mapping is compared.
//! The same transport carries v6/v7 one-book consolidated group reports, with
//! their distinct account-role and rounding registry closure. Historical
//! ownership and role controls, entity stocks and period activity, intercompany
//! eliminations, investment/capital eliminations, HalfEven NCI and both fixed
//! financial statements are independently reconstructed. Cross-book currency
//! translation and partially owned intermediate parents remain unsupported.
//!
//! Native v11 and functional v12 company statements independently bind the
//! custom definition to its authenticated activation control and reviewed chart,
//! reconstruct every exact row and comparative, and reproduce registered
//! presentation rounding with explicit residuals. Their scope is recomputation:
//! historical Approval-row admission, Human profiles, separation of duties and
//! the definition object's atomic birth are not proved by the journal prefix.
//! Custom comparisons and publication traces retain that original selection.
//! Traces reconstruct every intermediate report and presentation, including
//! zero-effect publications and offsetting changes hidden by the endpoint delta.
//! Their exact source commitments never substitute rounded display amounts.
//!
//! ProcedureCertificate v1 additionally replays `jet.round_amounts` and
//! `jet.period_end_timing` v1/v2, `duplicates.same_same_same` v1 and first-digit
//! Benford v2 from the complete native history. Different-date duplicate v1
//! and round-amount density v1 reproduce their nearest eligible pairs and exact
//! account populations. LIBR, FIFO, LIFO and pro-rata v2 reconstruct one account/source/unit/entity
//! stream through a required claim date, including signed overdrafts, declared
//! intraday order and evidence-linked replenishment. Tracing proves the named
//! calculation, not legal entitlement or source-document truth.
//! `jet.post_closing` v1 additionally
//! reconstructs the first journaled close of each period and the recording
//! distance of every live posting after it, including reopened periods.
//! `jet.weekend` v1 uses the literal document date, or the effective date when
//! no document date exists, without requiring a declared document period.
//! Exact duplicates reconstruct the full
//! leg multisets, effective dates and directed correction lineage. Authenticated
//! period declarations supply the exclusive ends and period citations. The
//! six-document closure binds native unit scales, procedure semantics and the
//! decision card's policy identifier.
//! Extended ProcedureCertificate v2 additionally carries unusual-account-pair
//! v2 and second/first-two-digit Benford v2. Account pairs use the historical
//! chart and complete live posting population, count reciprocal and split legs
//! once per entry, and reproduce the rarest-pair tie-break and work transcript.
//! Suspense aging v3 reconstructs settlement residuals at an optional effective
//! cutoff before grouping accounts with the historically assigned suspense
//! role. Capitalization v2 uses historical fixed-asset and accrued-expense
//! roles and account types to identify matching debit/credit postings.
//! Cash-flow solvency v6 reconstructs either the unscheduled as-of liquidity
//! screen or the complete live inline contractual schedule, including exact
//! installment relief, disputed obligations and original document intake
//! commitments. Unit/entity partitions remain separate; source-document
//! contents, external terms truth and legal insolvency are not established.
//! Relative-size factor and threshold splitting v1 additionally reconstruct
//! native-unit debit subsets, original per-leg party grouping, exact wide ratios
//! and complete inclusive date windows. Their thresholds retain full i128
//! precision. Both versions deliberately use the complete all-date population.
//! Graph structuring v2 independently allocates original credit legs against
//! remaining debit capacities, preserving both margins in each legal entity
//! and native unit. It rebuilds consecutive-gap transfer chains, including
//! split-leg multiplicity, exact thresholds and complete candidate counts.
//! Graph round trips v2 reuse that independent allocation and select only
//! asset accounts. Two-hop mode reproduces earliest opposite-direction pairs;
//! longer searches independently select canonical temporal cycles through up
//! to eight accounts. Exact amounts and unit/entity partitions, period-end
//! severity, path citations and one-use transfer identity are reproduced.
//! Exhausting the declared search budget refuses the entire result.
//! Quadratic allocation expansion is bounded before construction; exceeding
//! that bound refuses the report instead of omitting transfers.
//! Findings, citations, population, work and every output digest are rebuilt.
//! This statistical computation does not establish fraud or approval admission.

mod aging;
mod cash_flow;
mod cash_flow_split;
mod certificate;
mod consolidation;
mod custom_statement;
pub(crate) mod dimension;
mod dispatch_open_items;
mod dispatch_roll_forward;
mod dispatch_statements;
mod due_date;
mod due_date_reconciliation;
mod equity;
mod equity_diff;
mod explain;
mod external_feed;
mod filing_tieout;
mod functional;
pub(crate) use functional::{RateTerms, convert_magnitude, law_oid, rate_terms};
mod general_ledger;
mod indirect_cash_flow;
mod lots;
mod metadata;
mod native_subledger;
mod open_items;
mod portfolio;
mod procedure;
mod reconciliation;
mod registry;
mod regulatory;
mod replay;
mod roll_forward;
pub mod scenario;
mod statement;
mod statement_diff;
mod statement_trace;
mod summary;
mod temporal;
pub use aging::{
    VerifiedAgedOpenItem, VerifiedAging, VerifiedAgingAmounts, VerifiedAgingBand,
    VerifiedAgingCell, VerifiedAgingTotal,
};
pub use cash_flow::{
    CashFlowAccountRule, CashFlowActivity, CashFlowAssignment, CashFlowDecisionBasis,
    CashFlowDefinition, CashFlowPolicy, CashFlowPolicyDecision, CashFlowSection, CashFlowUnit,
    GeneralLedgerCell, GeneralLedgerLine, VerifiedCashFlow, VerifiedCashFlowPolicy,
    VerifiedGeneralLedger,
};
pub use cash_flow_split::{
    CashFlowLegSplit, CashFlowPortion, CashFlowSplitDefinition, VerifiedSplitCashFlow,
};
pub(crate) use consolidation::statements::GroupCoordinate;
pub use consolidation::{
    ConsolidationElimination, ConsolidationEquity, ConsolidationLeg, ConsolidationMember,
    ConsolidationPair, ConsolidationPairKind, VerifiedConsolidation,
};
pub(crate) use consolidation::{GroupAccount, GroupInputs};
pub use custom_statement::{
    PresentedStatementLine, VerifiedCustomActivation, VerifiedCustomStatement,
    VerifiedPresentedStatement,
};
pub use dimension::VerifiedDimensionSelection;
pub use due_date::{
    VerifiedDueDateAgedItem, VerifiedDueDateAging, VerifiedUnscheduled, VerifiedUnscheduledItem,
};
pub use due_date_reconciliation::VerifiedDueDateAgingReconciliation;
pub use equity::{
    EquityActivityKind, EquityMovement, EquityRollForwardUnit, VerifiedEquityRollForward,
};
pub use equity_diff::{
    EquityRollForwardDiffLine, EquityRollForwardDiffRequest, EquityRollForwardDiffUnit,
    VerifiedEquityRollForwardDiff,
};
pub use explain::{
    ExplanationCell, ExplanationCellChange, ExplanationColumn, ExplanationContribution,
    ExplanationEvidence, ExplanationSupersession, VerifiedBalanceExplanation,
};
pub use external_feed::{
    ExternalFeedManifest, ExternalFeedRequest, VerifiedExternalFeed, VerifiedExternalFeedBatch,
    VerifiedExternalFeedContribution, VerifiedExternalFeedLeg, VerifiedExternalFeedRow,
    VerifiedExternalFeedSummaryLeg, VerifiedExternalFeedTotal, VerifiedManifestReview,
};
pub use filing_tieout::{
    FILING_TIEOUT_CERTIFICATE_FORMAT, FilingFormatKind, FilingTieOutExpectation,
    TieOutVerificationScope, VerifiedFilingTieOut, verify_filing_tieout_certificate,
};
pub use functional::{
    VerifiedFunctionalCell, VerifiedFunctionalStatement, VerifiedFunctionalTrialBalance,
};
pub use general_ledger::VerifiedGeneralLedgerDetail;
pub use indirect_cash_flow::{
    AdjustmentCategory, AdjustmentSign, IndirectCashFlowAdjustment, IndirectCashFlowContribution,
    IndirectCashFlowDefinition, IndirectCashFlowUnit, VerifiedCashFlowBasis,
    VerifiedIndirectCashFlow,
};
pub use lots::{VerifiedLot, VerifiedLotAmount, VerifiedLotRelief, VerifiedLots};
pub(crate) use metadata::{DeclaredAccount, declared_chart, extract_entry_id, principal_metadata};
pub use native_subledger::{
    NativeSubledgerRequest, VerifiedNativeSubledger, VerifiedNativeSubledgerRow,
    VerifiedNativeSubledgerTotal,
};
pub use open_items::VerifiedOpenItemAccount as VerifiedReportAccount;
pub use open_items::{
    OpenItemBalanceLimit, OpenItemUnitPolicy, VerifiedApplication, VerifiedOpenItem,
    VerifiedOpenItemAccount, VerifiedOpenItems,
};
pub use portfolio::{
    AgingPortfolioRequest, AgingPortfolioScope, VerifiedAgingPortfolio,
    VerifiedAgingPortfolioAccount,
};
pub use procedure::{
    LEGACY_V1_DECISION_CARD_WARNING, VerifiedProcedure, VerifiedProcedureCalibration,
    VerifiedProcedureCoverage, VerifiedProcedureFinding, VerifiedProcedureParameters,
    VerifiedProcedureStatistic, VerifiedRecordKind,
};
pub use reconciliation::{VerifiedAgingReconciliation, VerifiedAgingReconciliationRow};
pub use registry::Reason as ExplanationReason;
pub use regulatory::{RegulatoryInstrumentInput, VerifiedRegulatorySchedule};
pub use roll_forward::{
    RollForwardAccount, RollForwardBucket, RollForwardMovement, RollForwardRow, VerifiedRollForward,
};
pub use statement::{StatementColumn, StatementLine, StatementMapping, VerifiedStatement};
pub use statement_diff::{
    StatementDiffValuation, StatementLineChange, StatementMappingChange,
    VerifiedCustomStatementComparison, VerifiedStatementDiff,
};
pub use statement_trace::{
    VerifiedStatementEntryEvent, VerifiedStatementEntryLink, VerifiedStatementPublication,
    VerifiedStatementTrace,
};
pub use summary::{SummaryScope, VerifiedSummaryGroup, VerifiedSummaryTrialBalance};
pub use temporal::{TimeObservation, VerifiedInstantSelection};
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;

use crate::blake3::hash_parts;
use crate::bundle::ReceiptFacts;
use crate::checkpoint::{SignedCheckpoint, verify_checkpoint};
#[cfg(test)]
use crate::codec::Writer;
use crate::codec::{DecodeError, Reader};
#[cfg(test)]
use crate::envelope::KIND_ENTRY;
use crate::envelope::{MAX_RECORD_BYTES, check_record};
use crate::proof::{Checkpoint, VerifyError, verify_prefix};
#[cfg(test)]
use crate::tree::{leaf_hash, root_of};

use certificate::{
    CERTIFICATE_FORMAT, Certificate, FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT, MAX_ROWS,
    STATEMENT_CERTIFICATE_FORMAT, Selection, certificate, strings, text,
};
#[cfg(test)]
use certificate::{
    DIMENSION_CERTIFICATE_FORMAT, DIMENSION_OUTPUT_FORMAT, FUNCTIONAL_CERTIFICATE_FORMAT,
    FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT, INSTANT_CERTIFICATE_FORMAT,
    OPEN_ITEMS_CERTIFICATE_FORMAT, OUTPUT_FORMAT,
};
#[cfg(test)]
use replay::output;
use replay::{HistoricalInputs, historical_inputs, replay_trial_balance};

pub const REPORT_BUNDLE_FORMAT: &[u8] = b"fa:report-bundle:v1";
pub const MAX_REPORT_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportError {
    /// The failed predicate, suitable for machine-readable verification output.
    pub predicate: &'static str,
    pub detail: String,
}
impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.detail)
    }
}
impl core::error::Error for ReportError {}
impl From<DecodeError> for ReportError {
    fn from(error: DecodeError) -> Self {
        failed("canonical_encoding", error.to_string())
    }
}
impl From<VerifyError> for ReportError {
    fn from(error: VerifyError) -> Self {
        failed("authenticated_prefix", error.to_string())
    }
}
fn failed(predicate: &'static str, detail: impl Into<String>) -> ReportError {
    ReportError {
        predicate,
        detail: detail.into(),
    }
}

/// Each row is independently reconstructed from authenticated entry payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRow {
    pub account: u128,
    pub code: String,
    pub name: String,
    pub account_type: u8,
    pub unit: u32,
    pub debits: i128,
    pub credits: i128,
    pub debits_pending: i128,
    pub credits_pending: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReport {
    pub scope: &'static str,
    /// Selected summary groups and complete historical posting-leaf coverage.
    /// `rows` still contains the entire native source, not only these groups.
    pub summary: Option<VerifiedSummaryTrialBalance>,
    /// Journaled native AR/AP designation and exact gross party/control columns.
    /// `rows` retains the complete native trial-balance source.
    pub native_subledger: Option<VerifiedNativeSubledger>,
    /// Retained external source batches and every selected control-account leg,
    /// with independently reconstructed gross detail and review citations.
    pub external_feed: Option<VerifiedExternalFeed>,
    /// Exact statistical procedure replay over the complete native population.
    /// No fraud finding, approval admission or policy activation is asserted.
    pub procedure: Option<VerifiedProcedure>,
    pub bundle_digest: [u8; 32],
    pub certificate_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub checkpoint: SignedCheckpoint,
    pub known_at: u64,
    /// Complete authenticated tick-bucket resolution, when the report was
    /// selected by an instant. This proves no external UTC or genesis policy.
    pub time_selection: Option<VerifiedInstantSelection>,
    pub effective_through: Option<i32>,
    pub activity: bool,
    pub periods: Vec<String>,
    pub rows: Vec<ReportRow>,
    /// Present for independently reconstructed native financial statements.
    pub statement: Option<VerifiedStatement>,
    /// Company layout, authenticated activation/chart binding, exact rows and
    /// optional rounded presentation. Historical approval admission is unjudged.
    pub custom_statement: Option<VerifiedCustomStatement>,
    /// Authenticated regulatory definition and independently replayed native GL
    /// projection. Declared Instrument attributes and filing compliance are unjudged.
    pub regulatory_schedule: Option<VerifiedRegulatorySchedule>,
    /// Two complete native statements and their exact historical bridge.
    pub statement_diff: Option<VerifiedStatementDiff>,
    /// Complete publication-by-publication attribution, including zero effects.
    pub statement_trace: Option<VerifiedStatementTrace>,
    /// Authenticated dimension hierarchy and exact values included in the fold.
    pub dimension: Option<VerifiedDimensionSelection>,
    /// Present for independently reconstructed native open-item reports.
    pub open_items: Option<VerifiedOpenItems>,
    /// Complete native-cost lot schedule and every recorded relief application.
    /// This does not assert independent admission under a disposal cost-flow law.
    pub lots: Option<VerifiedLots>,
    /// Exact period cells, whole-period commitment, contributions and history.
    pub explanation: Option<VerifiedBalanceExplanation>,
    /// Present for independently reconstructed historical effective-date aging.
    pub aging: Option<VerifiedAging>,
    /// Contractual installments and unscheduled items from journaled maturity terms.
    pub due_date_aging: Option<VerifiedDueDateAging>,
    /// Both source folds and their selected-account consistency comparison.
    pub aging_reconciliation: Option<VerifiedAgingReconciliation>,
    /// Selected and uncovered posting accounts, including zero-activity leaves.
    pub aging_portfolio: Option<VerifiedAgingPortfolio>,
    /// Due-date installments and unscheduled amounts compared to native stock.
    pub due_date_aging_reconciliation: Option<VerifiedDueDateAgingReconciliation>,
    /// Complete account/unit lead schedule with every classified posted leg.
    pub roll_forward: Option<VerifiedRollForward>,
    /// Complete direct cash flow, with independently derived policy decisions
    /// when its outer certificate carries a counterpart policy.
    pub cash_flow: Option<VerifiedCashFlow>,
    pub split_cash_flow: Option<VerifiedSplitCashFlow>,
    pub indirect_cash_flow: Option<VerifiedIndirectCashFlow>,
    /// Complete Statement of Changes in Equity, including owner role inputs.
    pub equity_roll_forward: Option<VerifiedEquityRollForward>,
    /// Two original v2 equity statements, independently replayed against the
    /// recipient's shared dates, units and owner-account roles.
    pub equity_roll_forward_diff: Option<VerifiedEquityRollForwardDiff>,
    /// Functional cells independently repriced from original Rate evidence.
    pub functional_trial_balance: Option<VerifiedFunctionalTrialBalance>,
    /// Financial-statement rows computed from independently repriced base amounts.
    pub functional_statement: Option<VerifiedFunctionalStatement>,
    /// Complete group statements, eliminations and noncontrolling interests,
    /// reconstructed from authenticated historical ownership and account roles.
    pub consolidation: Option<VerifiedConsolidation>,
    /// The comparative range of a range certificate (fa-zynl), replayed the
    /// same way at the same prefix.
    pub comparative_consolidation: Option<VerifiedConsolidation>,
    /// Whether report units are recipient parameters or come from a
    /// certificate-bound registry authenticated by a receipt or independent pin.
    pub unit_universe_source: &'static str,
    /// Exact canonical report bytes, independently reconstructed.
    pub output: Vec<u8>,
    pub checked_records: usize,
    pub receipt: Option<ReceiptFacts>,
}

struct ReplayCtx<'a> {
    major: u16,
    digest: [u8; 32],
    certificate_digest: [u8; 32],
    signed: SignedCheckpoint,
    receipt: Option<ReceiptFacts>,
    cert: Certificate<'a>,
    envelopes: Vec<crate::envelope::LeafEnvelope>,
    records: Vec<(usize, &'a [u8])>,
    bodies: Vec<(u64, &'a [u8])>,
    legs: Vec<Vec<crate::envelope::Leg>>,
    units: Vec<u32>,
    historical: HistoricalInputs<'a>,
    dimension: Option<VerifiedDimensionSelection>,
}

impl ReplayCtx<'_> {
    fn into_report(
        self,
        certificate_digest: [u8; 32],
        output_digest: [u8; 32],
        output: Vec<u8>,
    ) -> VerifiedReport {
        VerifiedReport {
            scope: "recomputation",
            summary: None,
            native_subledger: None,
            external_feed: None,
            procedure: None,
            bundle_digest: self.digest,
            certificate_digest,
            output_digest,
            checkpoint: self.signed,
            known_at: self.cert.known_at,
            time_selection: None,
            effective_through: None,
            activity: false,
            periods: Vec::new(),
            rows: Vec::new(),
            statement: None,
            custom_statement: None,
            regulatory_schedule: None,
            statement_diff: None,
            dimension: None,
            statement_trace: None,
            open_items: None,
            lots: None,
            explanation: None,
            aging: None,
            due_date_aging: None,
            aging_reconciliation: None,
            aging_portfolio: None,
            due_date_aging_reconciliation: None,
            roll_forward: None,
            cash_flow: None,
            split_cash_flow: None,
            indirect_cash_flow: None,
            equity_roll_forward: None,
            equity_roll_forward_diff: None,
            functional_trial_balance: None,
            functional_statement: None,
            consolidation: None,
            comparative_consolidation: None,
            unit_universe_source: "authenticated-registry",
            output,
            checked_records: self.records.len(),
            receipt: self.receipt,
        }
    }
}

/// Verify an offline report against recipient-owned keys and, when supplied,
/// an exact independently selected checkpoint. An optional detached receipt is
/// verified over this report bundle's digest using those same trusted keys.
/// An embedded checkpoint is never a trust anchor merely because it is present.
/// Version-2 reports require a receipt through this convenience API; use
/// verify_report_expected to supply a recipient-selected certificate instead.
/// Version-1 statements require verify_statement_report and recipient unit IDs.
pub fn verify_report(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_expected(bundle, trusted_keys, expected_checkpoint, receipt, None)
}

/// Verify a report with an independently selected source certificate digest.
/// For version-2 native reports, either this recipient-owned pin or a valid
/// production receipt is required: a checkpoint authenticates the journal, but cannot by
/// itself authenticate the certificate's definition and complete unit registry.
/// Never derive this expected digest from the untrusted bundle being verified.
pub fn verify_report_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        verify_checkpoint,
    )
}

/// Verify a portfolio against an independently chosen accounting question.
/// Scope identity is exact: AllPosting differs from an explicitly selected
/// list even when that list includes every posting account or all amounts are
/// zero. The ordinary version-2 contract still requires an outer certificate
/// pin or signed receipt; when supplied, both are checked.
pub fn verify_aging_portfolio_report_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &AgingPortfolioRequest,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    let report = verify_report_expected(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
    )?;
    let portfolio = report
        .aging_portfolio
        .as_ref()
        .ok_or_else(|| failed("portfolio_request", "recipient requires an aging portfolio"))?;
    portfolio::expect(portfolio, expected)?;
    Ok(report)
}

/// Verify a complete lot schedule with a recipient-selected cost base unit.
/// The base is a report premise, not an authenticated Book-genesis assertion.
/// Existing checkpoint, outer-certificate pin and receipt requirements remain
/// unchanged. This entry point refuses every report family other than lots.
pub fn verify_lots_report_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_base_unit: u32,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_lots_input(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        Some(expected_base_unit),
        verify_checkpoint,
    )
}

/// Verify both original equity statements and their exact comparison against
/// an independently chosen common accounting question. Outer certificate pins,
/// receipts and checkpoint trust retain their ordinary separate requirements.
/// This entry point refuses every other report family; the generic entry point
/// refuses equity comparisons because it has no independently supplied request.
pub fn verify_equity_roll_forward_diff_report_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &EquityRollForwardDiffRequest,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_recipient_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        None,
        Some(expected),
        verify_checkpoint,
    )
}

/// Recompute a complete native AR/AP reconciliation against a recipient-owned
/// code, control account, effective cutoff and fixed known-at. The whole
/// source trial balance, party declarations, designation and every gross
/// posted/pending column are independently reconstructed. Outer certificate
/// pins or signed receipts still authenticate the original registry closure;
/// a checkpoint alone cannot select that closure or accounting question.
/// Generic report verification refuses this family without this request.
pub fn verify_report_native_subledger_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &NativeSubledgerRequest,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_subledger_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        None,
        None,
        Some(expected),
        None,
        verify_checkpoint,
    )
}

/// Recompute a complete external-feed reconciliation for the recipient's
/// fixed feed, control account, effective cutoff and known-at. This proves
/// retained detail, original source/review record citations and exact gross
/// accounting effects, including uncovered and pending control legs. A signed
/// receipt or independently selected outer certificate digest must authenticate
/// the registry closure. External source completeness, native graph mirrors,
/// historical security admission and actual human independence are unjudged.
pub fn verify_report_external_feed_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &ExternalFeedRequest,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_subledger_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        None,
        None,
        None,
        Some((expected, None)),
        verify_checkpoint,
    )
}

/// Verify the exact recipient-declared population, its parent Workpaper's original
/// intake and its distinct recorded reviewer at the report's known-at.
pub fn verify_report_external_feed_with_reviewed_manifest(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &ExternalFeedRequest,
    expected_certificate: Option<&[u8; 32]>,
    manifest: &ExternalFeedManifest,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_subledger_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        None,
        None,
        None,
        Some((expected, Some(manifest))),
        verify_checkpoint,
    )
}

/// Recompute a v4 statement with a recipient-owned complete numeric unit list.
/// For version-1 bundles the definition is a report parameter: this authenticates
/// the underlying journal and arithmetic, not unit registration or definition
/// approval. Version-2 bundles still require a signed receipt, and the supplied
/// IDs must exactly match the authenticated registry closure.
pub fn verify_statement_report(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    units: &[u32],
) -> Result<VerifiedReport, ReportError> {
    verify_statement_report_expected(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        units,
        None,
    )
}

/// The explicit-unit verifier with an independently selected certificate pin.
/// Both the pin and any supplied receipt are checked; neither bypasses the other.
pub fn verify_statement_report_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    units: &[u32],
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        Some(units),
        verify_checkpoint,
    )
}

fn validate_units(units: &[u32]) -> Result<(), ReportError> {
    if units.is_empty() || units.len() > 4096 || !units.windows(2).all(|p| p[0] < p[1]) {
        return Err(failed(
            "statement_units",
            "supply 1..=4096 strictly ascending, distinct recipient-owned unit identifiers",
        ));
    }
    Ok(())
}

fn verify_report_with(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        None,
        authenticate,
    )
}

#[cfg(test)]
fn verify_report_with_units(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    units: Option<&[u32]>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        None,
        units,
        authenticate,
    )
}

fn verify_report_with_inputs(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
    recipient_units: Option<&[u32]>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_lots_input(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        recipient_units,
        None,
        authenticate,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_report_with_lots_input(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
    recipient_units: Option<&[u32]>,
    recipient_base_unit: Option<u32>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_recipient_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        recipient_units,
        recipient_base_unit,
        None,
        authenticate,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_report_with_recipient_inputs(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
    recipient_units: Option<&[u32]>,
    recipient_base_unit: Option<u32>,
    recipient_equity_diff: Option<&EquityRollForwardDiffRequest>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    verify_report_with_subledger_inputs(
        bundle,
        trusted_keys,
        expected_checkpoint,
        receipt,
        expected_certificate,
        recipient_units,
        recipient_base_unit,
        recipient_equity_diff,
        None,
        None,
        authenticate,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_report_with_subledger_inputs(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected_certificate: Option<&[u8; 32]>,
    recipient_units: Option<&[u32]>,
    recipient_base_unit: Option<u32>,
    recipient_equity_diff: Option<&EquityRollForwardDiffRequest>,
    recipient_native_subledger: Option<&NativeSubledgerRequest>,
    recipient_external_feed: Option<(&ExternalFeedRequest, Option<&ExternalFeedManifest>)>,
    authenticate: impl FnOnce(&[u8], &[[u8; 32]]) -> Result<SignedCheckpoint, VerifyError>,
) -> Result<VerifiedReport, ReportError> {
    if let Some(units) = recipient_units {
        validate_units(units)?;
    }
    if bundle.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(failed("bounded_input", "report bundle exceeds 64 MiB"));
    }
    let mut r = Reader::new(bundle);
    if r.bytes(64, "report_bundle.format")? != REPORT_BUNDLE_FORMAT {
        return Err(failed(
            "supported_report",
            "unsupported report bundle domain",
        ));
    }
    let major = r.u16("report_bundle.major")?;
    // Minor bits: 1, migration source manifests; 2, the units documents of a
    // statement comparison's or trace's earlier sources (fa-caud). Each bit
    // canonically denotes a nonempty section.
    let minor = r.u16("report_bundle.minor")?;
    if !matches!(major, 1..=3) || minor > 3 {
        return Err(failed(
            "supported_report",
            "unsupported report bundle format",
        ));
    }
    let certificate_bytes = r.bytes(MAX_REPORT_BUNDLE_BYTES, "report_bundle.certificate")?;
    let external_feed = if external_feed::recognizes(certificate_bytes) {
        Some(external_feed::decode(certificate_bytes)?)
    } else {
        None
    };
    match (&external_feed, recipient_external_feed) {
        (Some(certificate), Some((expected, _))) => {
            external_feed::bind_request(certificate, expected)?
        }
        (None, None) => {}
        _ => {
            return Err(failed(
                "external_feed_request",
                "external-feed reports require an independent fixed recipient request; that request is not applicable to another report family",
            ));
        }
    }
    let native_subledger = if native_subledger::recognizes(certificate_bytes) {
        Some(native_subledger::decode(certificate_bytes)?)
    } else {
        None
    };
    match (&native_subledger, recipient_native_subledger) {
        (Some(certificate), Some(expected)) => {
            native_subledger::bind_request(certificate, expected)?;
        }
        (None, None) => {}
        _ => {
            return Err(failed(
                "native_subledger_request",
                "native subledger reports require an independent fixed recipient request; that request is not applicable to another report family",
            ));
        }
    }
    let procedure = if procedure::recognizes(certificate_bytes) {
        Some(procedure::decode(certificate_bytes)?)
    } else {
        None
    };
    let equity_diff = if equity_diff::recognizes(certificate_bytes) {
        Some(equity_diff::decode(certificate_bytes)?)
    } else {
        None
    };
    match (&equity_diff, recipient_equity_diff) {
        (Some(certificate), Some(expected)) => equity_diff::bind(certificate, expected)?,
        (None, None) => {}
        _ => {
            return Err(failed(
                "equity_diff_request",
                "equity comparisons require an independent recipient request; that request is not applicable to another report family",
            ));
        }
    }
    let lots = if lots::recognizes(certificate_bytes) {
        Some(lots::decode(certificate_bytes)?)
    } else {
        None
    };
    match (&lots, recipient_base_unit) {
        (Some(certificate), Some(base)) if certificate.base_unit == base => {}
        (None, None) => {}
        _ => {
            return Err(failed(
                "lots_base_unit",
                "lot reports require the recipient's matching expected base unit; that premise is not applicable to another report family",
            ));
        }
    }
    let summary = if summary::recognizes(certificate_bytes) {
        Some(summary::decode(certificate_bytes)?)
    } else {
        None
    };
    let statement_diff = if statement_diff::recognizes(certificate_bytes) {
        Some(statement_diff::decode(certificate_bytes)?)
    } else {
        None
    };
    let statement_trace = if statement_trace::recognizes(certificate_bytes) {
        Some(statement_trace::decode(certificate_bytes)?)
    } else {
        None
    };
    // Each supported composition has a fixed depth. Equity has one roll-forward
    // source; split cash flow also retains its original roll-forward directly,
    // and policy cash flow has one direct-cash source over a roll-forward, or
    // one split source when the policy divided a leg. The policy decoder admits
    // only the source its version names.
    // No generic recursive certificate dispatch is accepted.
    let equity_bytes = equity_diff
        .as_ref()
        .map_or(certificate_bytes, |value| value.after);
    let equity = if equity::recognizes(equity_bytes) {
        Some(equity::decode(equity_bytes)?)
    } else {
        None
    };
    let indirect_cash = if indirect_cash_flow::recognizes(certificate_bytes) {
        Some(indirect_cash_flow::decode(certificate_bytes)?)
    } else {
        None
    };
    let cash_certificate_bytes = indirect_cash
        .as_ref()
        .map_or(certificate_bytes, |value| value.source);
    let cash_policy = if cash_flow::policy::recognizes(cash_certificate_bytes) {
        Some(cash_flow::policy::decode(cash_certificate_bytes)?)
    } else {
        None
    };
    let cash_bytes = cash_policy
        .as_ref()
        .map_or(cash_certificate_bytes, |value| value.source);
    let split_cash = if cash_flow_split::recognizes(cash_bytes) {
        Some(cash_flow_split::decode(cash_bytes)?)
    } else {
        None
    };
    let cash = if cash_flow::recognizes(cash_bytes) {
        Some(cash_flow::decode(cash_bytes)?)
    } else {
        None
    };
    let roll_forward_bytes = cash
        .as_ref()
        .map(|value| value.source)
        .or_else(|| equity.as_ref().map(|value| value.source))
        .or_else(|| split_cash.as_ref().map(|value| value.source))
        .unwrap_or(certificate_bytes);
    let reconciliation = if reconciliation::recognizes(certificate_bytes) {
        Some(reconciliation::decode(certificate_bytes)?)
    } else {
        None
    };
    let portfolio = if portfolio::recognizes(certificate_bytes) {
        Some(portfolio::decode(certificate_bytes)?)
    } else {
        None
    };
    let due_date_reconciliation = if due_date_reconciliation::recognizes(certificate_bytes) {
        Some(due_date_reconciliation::decode(certificate_bytes)?)
    } else {
        None
    };
    let aging = if let Some(value) = &reconciliation {
        Some(aging::decode(value.aging)?)
    } else if let Some(value) = &portfolio {
        Some(aging::decode(value.aging)?)
    } else if aging::recognizes(certificate_bytes) {
        Some(aging::decode(certificate_bytes)?)
    } else {
        None
    };
    let due_date = if let Some(value) = &due_date_reconciliation {
        Some(due_date::decode(value.aging)?)
    } else if due_date::recognizes(certificate_bytes) {
        Some(due_date::decode(certificate_bytes)?)
    } else {
        None
    };
    let roll_forward = if roll_forward::recognizes(roll_forward_bytes) {
        Some(roll_forward::decode(roll_forward_bytes)?)
    } else {
        None
    };
    let source = aging
        .as_ref()
        .map(|value| value.source)
        .or_else(|| due_date.as_ref().map(|value| value.source))
        .or_else(|| roll_forward.as_ref().map(|value| value.source))
        .or_else(|| statement_diff.as_ref().map(|value| value.after))
        .or_else(|| {
            statement_trace
                .as_ref()
                .and_then(|value| value.sources.last().copied())
        })
        .or_else(|| summary.as_ref().map(|value| value.source))
        .or_else(|| lots.as_ref().map(|value| value.source))
        .or_else(|| procedure.as_ref().map(|value| value.source))
        .or_else(|| native_subledger.as_ref().map(|value| value.source))
        .or_else(|| external_feed.as_ref().map(|value| value.source))
        .unwrap_or(certificate_bytes);
    let cert = certificate(source)?;
    if let Some(request) = &native_subledger {
        native_subledger::bind_source(request, &cert)?;
    }
    if let Some(request) = &external_feed {
        external_feed::bind_source(request, &cert)?;
    }
    if procedure.is_some()
        && (!matches!(cert.selection, Selection::OpenItems(None))
            || cert.time_selection.is_some()
            || cert.branch != [0; 16]
            || cert.dimension.is_some()
            || cert.functional)
    {
        return Err(failed(
            "procedure_selection",
            "procedures require a complete sequence-selected trunk native OpenItems source",
        ));
    }
    if lots.is_some()
        && (!matches!(cert.selection, Selection::OpenItems(Some(_)))
            || cert.time_selection.is_some()
            || cert.branch != [0; 16]
            || cert.dimension.is_some()
            || cert.functional)
    {
        return Err(failed(
            "supported_report",
            "lots require a sequence-selected trunk OpenItems source for one account",
        ));
    }
    if summary.is_some()
        && (cert.branch != [0; 16]
            || cert.time_selection.is_some()
            || cert.dimension.is_some()
            || cert.functional
            || !matches!(
                cert.selection,
                Selection::Periods(_) | Selection::AsOf(_) | Selection::Activity(_)
            ))
    {
        return Err(failed(
            "supported_report",
            "summary v1 requires a sequence-selected trunk native trial balance",
        ));
    }
    let before_statement = statement_diff
        .as_ref()
        .map(|comparison| certificate(comparison.before))
        .transpose()?;
    // The registry closures of a comparison's or trace's earlier sources that
    // differ from the report's, each once, in source order (fa-caud). The
    // bundle carries one earlier units document for each, in this order.
    let earlier_closures: Vec<[u8; 32]> = {
        let mut closures = Vec::new();
        let sources = match (&before_statement, &statement_trace) {
            (Some(before), _) => vec![before.registry_digest],
            (None, Some(trace)) => trace
                .sources
                .iter()
                .map(|raw| certificate(raw).map(|source| source.registry_digest))
                .collect::<Result<_, _>>()?,
            (None, None) => Vec::new(),
        };
        for closure in sources {
            if closure != cert.registry_digest && !closures.contains(&closure) {
                closures.push(closure);
            }
        }
        closures
    };
    if let Some(before) = &before_statement {
        statement_diff::bind(before, &cert)?;
    }
    // Without minor bit 2 no earlier units travel, so every source must have
    // the report's registry closure, as before fa-caud.
    if minor & 2 == 0 && !earlier_closures.is_empty() {
        return Err(failed(
            "registry_closure",
            "comparison and trace sources require the report's authenticated registry closure unless the bundle carries their earlier units documents",
        ));
    }
    if (aging.is_some() || due_date.is_some())
        && (!matches!(cert.selection, Selection::OpenItems(_)) || cert.time_selection.is_some())
    {
        return Err(failed(
            "supported_report",
            "aging requires a sequence-selected native OpenItems source",
        ));
    }
    if let Some(request) = &roll_forward
        && (cert.selection != Selection::AsOf(request.effective_through)
            || cert.time_selection.is_some()
            || cert.dimension.is_some()
            || cert.functional)
    {
        return Err(failed(
            "supported_report",
            "roll-forward requires a sequence-selected native trial balance as of its closing day",
        ));
    }
    let control = reconciliation
        .as_ref()
        .or(due_date_reconciliation.as_ref())
        .map(|value| value.control)
        .or_else(|| portfolio.as_ref().map(|value| value.control))
        .map(certificate)
        .transpose()?;
    if let (Some(aging), Some(control)) = (&aging, &control) {
        if portfolio.is_some() {
            portfolio::bind(aging, &cert, control)?;
        } else {
            reconciliation::bind(aging, &cert, control)?;
        }
    }
    if let (Some(aging), Some(control)) = (&due_date, &control) {
        due_date_reconciliation::bind(aging, &cert, control)?;
    }
    if control
        .as_ref()
        .is_some_and(|control| control.source_storage != cert.source_storage)
    {
        return Err(failed(
            "certificate_closure",
            "reconciliation sources at one frontier must retain the same source storage closure",
        ));
    }
    let certificate_digest = equity_diff
        .as_ref()
        .map(|value| value.digest)
        .or_else(|| indirect_cash.as_ref().map(|value| value.digest))
        .or_else(|| equity.as_ref().map(|value| value.digest))
        .or_else(|| cash_policy.as_ref().map(|value| value.digest))
        .or_else(|| cash.as_ref().map(|value| value.digest))
        .or_else(|| split_cash.as_ref().map(|value| value.digest))
        .or_else(|| reconciliation.as_ref().map(|value| value.digest))
        .or_else(|| portfolio.as_ref().map(|value| value.digest))
        .or_else(|| due_date_reconciliation.as_ref().map(|value| value.digest))
        .or_else(|| aging.as_ref().map(|value| value.digest))
        .or_else(|| due_date.as_ref().map(|value| value.digest))
        .or_else(|| roll_forward.as_ref().map(|value| value.digest))
        .or_else(|| statement_diff.as_ref().map(|value| value.digest))
        .or_else(|| statement_trace.as_ref().map(|value| value.digest))
        .or_else(|| summary.as_ref().map(|value| value.digest))
        .or_else(|| lots.as_ref().map(|value| value.digest))
        .or_else(|| procedure.as_ref().map(|value| value.digest))
        .or_else(|| native_subledger.as_ref().map(|value| value.digest))
        .or_else(|| external_feed.as_ref().map(|value| value.digest))
        .unwrap_or(cert.digest);
    let is_consolidation = matches!(
        cert.selection,
        Selection::Consolidation(_)
            | Selection::DeclaredConsolidation(_)
            | Selection::ConsolidationRange(_)
    );
    if (cert.functional || is_consolidation) != (major == 3) {
        return Err(failed(
            "supported_report",
            "functional v5/v10/v12/v13 and consolidation v6/v7/v14/v15/v17/v18 certificates require version-3 bundles; v1/v2 report semantics are unchanged",
        ));
    }
    let is_statement = matches!(cert.selection, Selection::Statement(_));
    let is_custom_statement = matches!(cert.selection, Selection::CustomStatement(_));
    let is_regulatory_schedule = matches!(cert.selection, Selection::RegulatorySchedule(_));
    if is_regulatory_schedule && cert.time_selection.is_some() {
        return Err(failed(
            "supported_report",
            "native regulatory schedules require a sequence-selected trunk report",
        ));
    }
    let is_open_items = matches!(cert.selection, Selection::OpenItems(_));
    let is_explanation = matches!(cert.selection, Selection::ExplainBalance { .. });
    if ((!is_statement || cert.functional) && recipient_units.is_some())
        || (!is_statement
            && !is_custom_statement
            && !is_regulatory_schedule
            && !is_open_items
            && !is_explanation
            && cert.dimension.is_none()
            && roll_forward.is_none()
            && summary.is_none()
            && native_subledger.is_none()
            && external_feed.is_none()
            && major == 2)
    {
        return Err(failed(
            "supported_report",
            "registry bundles require a native statement, custom statement, regulatory schedule, dimension-filtered trial balance, OpenItems, ExplainBalance, summary, native subledger, external feed, roll-forward, equity or direct cash flow; explicit unit universes require a v4 statement",
        ));
    }
    if (is_open_items
        || is_explanation
        || roll_forward.is_some()
        || statement_diff.is_some() && !cert.functional
        || statement_trace.is_some() && !cert.functional
        || is_custom_statement && !cert.functional
        || is_regulatory_schedule
        || summary.is_some()
        || native_subledger.is_some()
        || external_feed.is_some())
        && major != 2
    {
        return Err(failed(
            "registry_closure",
            "native v3/v9/v11 reports, summaries, native subledgers, external feeds, roll-forwards, equity, direct cash flows and statement comparisons require a version-2 bundle with their authenticated complete registry closure",
        ));
    }
    if is_statement && major == 1 && recipient_units.is_none() {
        return Err(failed(
            "statement_units",
            "a version-1 native statement requires independently supplied unit identifiers; use verify_statement_report or fa-verify report --units",
        ));
    }
    if expected_certificate.is_some_and(|expected| *expected != certificate_digest) {
        return Err(failed(
            "recipient_certificate",
            "report uses another certificate than the recipient requested",
        ));
    }
    if major >= 2 && receipt.is_none() && expected_certificate.is_none() {
        return Err(failed(
            "report_input_authority",
            "native report inputs, composed report selections and complete unit registries require a valid production receipt or an independently selected outer report certificate digest",
        ));
    }
    let signed_bytes = r.bytes(1024 * 1024, "report_bundle.checkpoint")?;
    let signed = authenticate(signed_bytes, trusted_keys)
        .map_err(|e| failed("checkpoint_signature", e.to_string()))?;
    if expected_checkpoint.is_some_and(|expected| *expected != signed.checkpoint) {
        return Err(failed(
            "recipient_checkpoint",
            "bundle uses another checkpoint than the recipient requested",
        ));
    }
    let anchor = &signed.checkpoint;
    if cert.branch != [0; 16]
        || (cert.book, cert.branch) != (anchor.book_id, anchor.branch_id)
        || cert.known_at > anchor.through_seq
    {
        return Err(failed(
            "report_coordinate",
            "report coordinate is outside the authenticated checkpoint prefix",
        ));
    }
    let prefix = verify_prefix(
        r.bytes(MAX_REPORT_BUNDLE_BYTES, "report_bundle.prefix")?,
        anchor,
    )?;
    let n = r.count(MAX_ROWS, 8, "report_bundle.records")?;
    if n != prefix.envelopes.len() {
        return Err(failed(
            "record_completeness",
            "every checkpoint leaf must have exactly one payload",
        ));
    }
    let mut records = Vec::with_capacity(n);
    let mut legs = Vec::with_capacity(n);
    for envelope in &prefix.envelopes {
        let len = r.u32("record.proposal_len")? as usize;
        let payload = r.bytes(MAX_RECORD_BYTES, "record.payload")?;
        legs.push(
            check_record(envelope, payload, len)
                .map_err(|e| {
                    failed(
                        "record_derivation",
                        format!(
                            "the payload of the record at sequence {} (class {}) is not the one its envelope commits: {}",
                            envelope.commit_seq,
                            envelope.class,
                            VerifyError::Record(e)
                        ),
                    )
                })?,
        );
        records.push((len, payload));
    }
    let n = r.count(records.len(), 12, "report_bundle.migrations")?;
    let mut bodies = Vec::with_capacity(n);
    for _ in 0..n {
        bodies.push((
            r.u64("migration.open_index")?,
            r.bytes(MAX_RECORD_BYTES, "migration.body")?,
        ));
    }
    let mut manifests = Vec::new();
    if minor & 1 == 1 {
        let n = r.count(records.len(), 12, "report_bundle.source_manifests")?;
        // Minor bit 1 canonically denotes a nonempty source-manifest closure.
        // The checkpoint and certificate authenticate the accounting inputs,
        // but do not authorize an alternate encoding of the transport itself.
        if n == 0 {
            return Err(failed(
                "supported_report",
                "report bundle minor 1 requires migration source manifests; leave that bit clear when no source witness is needed",
            ));
        }
        for _ in 0..n {
            manifests.push((
                r.u64("migration_source.bind_index")?,
                r.bytes(MAX_RECORD_BYTES, "migration_source.manifest")?,
            ));
        }
    }
    let bodies = crate::migration_balance::join_report_witnesses(
        &prefix.envelopes,
        &records,
        bodies,
        manifests,
    )?;
    let mut functional_registry = None;
    let mut consolidation_registry = None;
    let mut lot_units = None;
    let mut procedure_registry = None;
    let mut units_registry_bytes = None;
    let mut earlier_units = Vec::new();
    if minor & 2 == 2 && (major < 2 || earlier_closures.is_empty()) {
        return Err(failed(
            "supported_report",
            "report bundle minor 2 is for a statement comparison or trace with authenticated registries whose earlier sources have another registry closure",
        ));
    }
    let (units, supersession_reasons) = if major >= 2 {
        let n = r.count(
            if external_feed.is_some() {
                8
            } else if is_consolidation && cert.functional {
                7
            } else if major == 3 || procedure.is_some() || native_subledger.is_some() {
                6
            } else if is_explanation || is_custom_statement {
                5
            } else {
                4
            },
            8,
            "report_bundle.registries",
        )?;
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            inputs.push((
                text(&mut r, 64, "registry.name")?,
                r.bytes(1024 * 1024, "registry.canonical")?,
            ));
        }
        let (units, reasons) = if let Some(request) = &external_feed {
            (
                registry::external_feed::verify(
                    &inputs,
                    &cert.registry_digest,
                    &request.registry_digest,
                )?,
                BTreeMap::new(),
            )
        } else if let Some(request) = &native_subledger {
            (
                registry::native_subledger::verify(
                    &inputs,
                    &cert.registry_digest,
                    request.version,
                    &request.registry_digest,
                )?,
                BTreeMap::new(),
            )
        } else if let Some(request) = &procedure {
            let definitions = registry::verify_procedure(
                &inputs,
                &cert.registry_digest,
                &request.registry_digest,
                request.parameters,
                request.version,
            )?;
            let units = definitions.unit_scales.keys().copied().collect();
            procedure_registry = Some(definitions);
            (units, BTreeMap::new())
        } else if is_consolidation {
            let definitions =
                registry::verify_consolidation(&inputs, &cert.registry_digest, cert.functional)?;
            let units = definitions.units.clone();
            consolidation_registry = Some(definitions);
            (units, BTreeMap::new())
        } else if major == 3 {
            let definitions = registry::verify_functional(&inputs, &cert.registry_digest)?;
            if is_custom_statement {
                registry::verify_custom_rounding(&inputs)?;
            }
            let units = definitions.units.keys().copied().collect();
            functional_registry = Some(definitions);
            (units, BTreeMap::new())
        } else if is_custom_statement {
            (
                registry::verify_custom(&inputs, &cert.registry_digest)?,
                BTreeMap::new(),
            )
        } else {
            let verified = registry::verify(&inputs, &cert.registry_digest, is_explanation)?;
            if lots.is_some() {
                lot_units = Some(registry::lot_units(&inputs)?);
            }
            verified
        };
        if recipient_units.is_some_and(|expected| expected != units.as_slice()) {
            return Err(failed(
                "statement_units",
                "recipient unit identifiers differ from the authenticated complete registry universe",
            ));
        }
        units_registry_bytes = inputs
            .iter()
            .find(|(name, _)| *name == "units")
            .map(|(_, bytes)| *bytes);
        // Minor bit 2 (fa-caud): after the report's registries, one units
        // document for each earlier source closure, in source order. With the
        // report's other documents each must give exactly that closure.
        if minor & 2 == 2 {
            let n = r.count(earlier_closures.len(), 4, "report_bundle.earlier_units")?;
            if n == 0 || n != earlier_closures.len() {
                return Err(failed(
                    "supported_report",
                    "report bundle minor 2 carries one units document for each earlier registry closure of a statement comparison's or trace's sources, and needs at least one",
                ));
            }
            for expected in &earlier_closures {
                let document = r.bytes(1024 * 1024, "earlier_units.canonical")?;
                let (closure, ids) = registry::earlier_units(&inputs, document)?;
                if closure != *expected {
                    return Err(failed(
                        "registry_closure",
                        "an earlier units document does not give its source the registry closure the source certificate binds",
                    ));
                }
                earlier_units.push((closure, ids, document));
            }
        }
        let class_limit = registry::entry_class_limit(&inputs)?;
        // A checkpoint may extend beyond this report's historical cut. Its
        // later records still undergo full envelope derivation, but a newly
        // registered inert control cannot change the earlier registry closure.
        if prefix.envelopes.iter().any(|envelope| {
            envelope.kind == crate::envelope::KIND_ENTRY
                && envelope.commit_seq <= cert.known_at
                && envelope.class > class_limit
        }) {
            return Err(failed(
                "registry_closure",
                "an entry class is absent from the authenticated historical registry",
            ));
        }
        (units, reasons)
    } else {
        (
            recipient_units.unwrap_or_default().to_vec(),
            BTreeMap::new(),
        )
    };
    let mut functional_book = None;
    let mut functional_rates = Vec::new();
    if major == 3 {
        functional_book = Some(r.bytes(functional::MAX_BOOK_BYTES, "functional.book_parameters")?);
        let count = r.count(functional::MAX_RATES, 36, "functional.rates")?;
        for _ in 0..count {
            functional_rates.push((
                r.fixed("functional.rate_oid")?,
                r.bytes(functional::MAX_RATE_BYTES, "functional.rate_document")?,
            ));
        }
    }
    if is_consolidation && !cert.functional && !functional_rates.is_empty() {
        return Err(failed(
            "supported_report",
            "native consolidation does not consume Rate documents",
        ));
    }
    r.finish("report bundle")?;
    let digest = hash_parts(REPORT_BUNDLE_FORMAT, &[bundle]);
    let receipt = receipt
        .map(|raw| {
            crate::bundle::receipt_grade(raw, &digest, trusted_keys)
                .map_err(|e| failed("production_receipt", e))
        })
        .transpose()?;
    if let Some(time) = &cert.time_selection {
        temporal::verify(
            time,
            cert.known_at,
            anchor.through_seq,
            &prefix.envelopes,
            &records,
        )?;
    }
    let mut historical = historical_inputs(&cert, &prefix.envelopes, &records, &bodies)?;
    if let Some(units_bytes) = units_registry_bytes {
        registry::verify_evolved_units(units_bytes, &historical.schema.evolved_units)?;
    } else if recipient_units.is_some()
        && historical
            .schema
            .evolved_units
            .keys()
            .any(|id| units.binary_search(id).is_err())
    {
        return Err(failed(
            "statement_units",
            "recipient unit identifiers omit a journaled evolved unit",
        ));
    }
    let dimension = cert
        .dimension
        .as_ref()
        .map(|selection| {
            historical
                .dimension_history
                .selection(&cert.book, selection, functional_book)
        })
        .transpose()?;
    let source_units = statement_diff::SourceUnits::new(
        cert.registry_digest,
        units.clone(),
        historical.schema.evolved_units.clone(),
        earlier_units,
    );
    let ctx = ReplayCtx {
        major,
        digest,
        certificate_digest,
        signed,
        receipt,
        cert,
        envelopes: prefix.envelopes,
        records,
        bodies,
        legs,
        units,
        historical,
        dimension,
    };
    let statement_inputs = dispatch_statements::StatementDispatchInputs {
        consolidation_registry: consolidation_registry.as_ref(),
        functional_registry: functional_registry.as_ref(),
        functional_book,
        functional_rates: &functional_rates,
        statement_trace: statement_trace.as_ref(),
        statement_diff: statement_diff.as_ref(),
        before_statement: before_statement.as_ref(),
        source_units: &source_units,
    };
    if matches!(
        ctx.cert.selection,
        Selection::Consolidation(_)
            | Selection::DeclaredConsolidation(_)
            | Selection::ConsolidationRange(_)
    ) {
        return dispatch_statements::replay_consolidation(ctx, &statement_inputs);
    }
    if matches!(ctx.cert.selection, Selection::RegulatorySchedule(_)) {
        return dispatch_statements::replay_regulatory_schedule(ctx);
    }
    if matches!(ctx.cert.selection, Selection::CustomStatement(_)) {
        return dispatch_statements::replay_custom_statement(ctx, &statement_inputs);
    }
    if ctx.cert.functional {
        return dispatch_statements::replay_functional(ctx, &statement_inputs);
    }
    if let Selection::OpenItems(account_filter) = ctx.cert.selection {
        return dispatch_open_items::replay_open_items_family(
            ctx,
            account_filter,
            dispatch_open_items::OpenItemsDispatchInputs {
                procedure: procedure.as_ref(),
                procedure_registry,
                lots: lots.as_ref(),
                lot_units: lot_units.as_ref(),
                due_date: due_date.as_ref(),
                due_date_reconciliation: due_date_reconciliation.as_ref(),
                aging: aging.as_ref(),
                portfolio: portfolio.as_ref(),
                reconciliation: reconciliation.as_ref(),
                control: control.as_ref(),
            },
        );
    }
    if let Selection::ExplainBalance { account, period } = &ctx.cert.selection {
        let account = *account;
        let period = period.clone();
        return dispatch_open_items::replay_explain_balance(
            ctx,
            account,
            period,
            &supersession_reasons,
        );
    }
    if matches!(ctx.cert.selection, Selection::Statement(_)) {
        return dispatch_statements::replay_native_statement(ctx, &statement_inputs);
    }
    dispatch_roll_forward::replay_trial_balance_and_compositions(
        ctx,
        dispatch_roll_forward::TrialBalanceTailInputs {
            roll_forward: roll_forward.as_ref(),
            equity: equity.as_ref(),
            equity_diff: equity_diff.as_ref(),
            cash: cash.as_ref(),
            cash_policy: cash_policy.as_ref(),
            split_cash: split_cash.as_ref(),
            indirect_cash: indirect_cash.as_ref(),
            summary: summary.as_ref(),
            native_subledger: native_subledger.as_ref(),
            external_feed: external_feed.as_ref(),
            recipient_external_feed,
        },
    )
}

#[cfg(test)]
#[test]
fn consolidation_with_fx_pair_verifies_offline_and_refuses_one_cent_tamper() {
    functional::tests::consolidation::verify_fx_declared_pair_and_one_cent_tamper();
}

/// Acceptance test for `fa-r8zg.20`: offline verifier rejects a forged
/// `split_conformal_calibrated` claim in an `FADC` v2 procedure decision card
/// while still replaying retained historical `FADC` v1 certificates unchanged.
#[cfg(test)]
#[test]
fn forged_calibration_claim_is_rejected_offline() {
    procedure::tests::verify_forged_calibration_claim_is_rejected_offline();
}

// =============================================================================
// Independent offline verification of foreign CarryingTransfer reclassifications
// (FX law 12, extension 45 `fa:fx-carrying-transfer:v1`; plan §5.2/§8.2, fa-r8zg.27)
// =============================================================================

const CARRYING_TRANSFER_FORMAT: &[u8] = b"fa:fx-carrying-transfer:v1";
const CARRYING_TRANSFER_BASIS_DOMAIN: &[u8] = b"fa:fx-carrying-transfer-basis:v1";

/// Independently decoded `fa:fx-carrying-transfer:v1` extension payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineCarryingTransferBasis {
    pub source_vid: u128,
    pub source_digest: [u8; 32],
    pub source_ordinal: u16,
    pub known_at: u64,
    pub basis_digest: [u8; 32],
    pub source_remaining_native: i128,
    pub source_remaining_base: i128,
    pub moved_native: i128,
    pub moved_historical_base: i128,
    pub moved_valuation_base: i128,
    pub moved_base: i128,
    pub remaining_after_native: i128,
    pub remaining_after_base: i128,
    pub source_valuation_account: Option<u128>,
    pub destination_valuation_account: Option<u128>,
}

impl OfflineCarryingTransferBasis {
    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        let mut r = crate::codec::Reader::new(bytes);
        let bad = |msg: &str| ReportError {
            predicate: "functional_carrying",
            detail: msg.to_string(),
        };
        let magic = r
            .fixed::<{ CARRYING_TRANSFER_FORMAT.len() }>("fx_carrying_transfer.format")
            .map_err(|_| bad("truncated CarryingTransfer format header"))?;
        if magic.as_slice() != CARRYING_TRANSFER_FORMAT {
            return Err(bad("unknown CarryingTransfer format header"));
        }
        let source_vid = r
            .u128("fx_carrying_transfer.source_vid")
            .map_err(|_| bad("truncated source_vid"))?;
        let source_digest = r
            .fixed::<32>("fx_carrying_transfer.source_digest")
            .map_err(|_| bad("truncated source_digest"))?;
        let source_ordinal = r
            .u16("fx_carrying_transfer.source_ordinal")
            .map_err(|_| bad("truncated source_ordinal"))?;
        let known_at = r
            .u64("fx_carrying_transfer.known_at")
            .map_err(|_| bad("truncated known_at"))?;
        let basis_digest = r
            .fixed::<32>("fx_carrying_transfer.basis_digest")
            .map_err(|_| bad("truncated basis_digest"))?;
        let source_remaining_native = r
            .i128("source_remaining_native")
            .map_err(|_| bad("truncated source_remaining_native"))?;
        let source_remaining_base = r
            .i128("source_remaining_base")
            .map_err(|_| bad("truncated source_remaining_base"))?;
        let moved_native = r
            .i128("moved_native")
            .map_err(|_| bad("truncated moved_native"))?;
        let moved_historical_base = r
            .i128("moved_historical_base")
            .map_err(|_| bad("truncated moved_historical_base"))?;
        let moved_valuation_base = r
            .i128("moved_valuation_base")
            .map_err(|_| bad("truncated moved_valuation_base"))?;
        let moved_base = r
            .i128("moved_base")
            .map_err(|_| bad("truncated moved_base"))?;
        let remaining_after_native = r
            .i128("remaining_after_native")
            .map_err(|_| bad("truncated remaining_after_native"))?;
        let remaining_after_base = r
            .i128("remaining_after_base")
            .map_err(|_| bad("truncated remaining_after_base"))?;
        let source_valuation_account = r
            .present("source_valuation_account")
            .map_err(|_| bad("truncated source_valuation_account tag"))?
            .then(|| {
                r.u128("source_valuation_account")
                    .map_err(|_| bad("truncated source_valuation_account"))
            })
            .transpose()?;
        let destination_valuation_account = r
            .present("destination_valuation_account")
            .map_err(|_| bad("truncated destination_valuation_account tag"))?
            .then(|| {
                r.u128("destination_valuation_account")
                    .map_err(|_| bad("truncated destination_valuation_account"))
            })
            .transpose()?;
        r.finish("fx_carrying_transfer")
            .map_err(|_| bad("trailing bytes in CarryingTransfer basis"))?;
        let has_val_routes =
            source_valuation_account.is_some() && destination_valuation_account.is_some();
        let no_val_routes =
            source_valuation_account.is_none() && destination_valuation_account.is_none();
        if source_remaining_native <= 0
            || source_remaining_base < 0
            || moved_native <= 0
            || moved_native > source_remaining_native
            || moved_historical_base < 0
            || moved_historical_base.checked_add(moved_valuation_base) != Some(moved_base)
            || moved_base < 0
            || moved_base > source_remaining_base
            || remaining_after_native != source_remaining_native - moved_native
            || remaining_after_base != source_remaining_base - moved_base
            || (moved_valuation_base == 0 && !no_val_routes)
            || (moved_valuation_base != 0 && !has_val_routes)
        {
            return Err(bad("CarryingTransfer basis bounds invariant failed"));
        }
        Ok(Self {
            source_vid,
            source_digest,
            source_ordinal,
            known_at,
            basis_digest,
            source_remaining_native,
            source_remaining_base,
            moved_native,
            moved_historical_base,
            moved_valuation_base,
            moved_base,
            remaining_after_native,
            remaining_after_base,
            source_valuation_account,
            destination_valuation_account,
        })
    }
}

/// Exact 256-bit `(a * b) / d` with `HalfEven` rounding (zero floats, zero overflow).
fn mul_div_half_even_u128(a: u128, b: u128, d: u128) -> Option<u128> {
    if d == 0 {
        return None;
    }
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let (mid, carry1) = p1.overflowing_add(p2);
    let (lo, carry2) = p0.overflowing_add(mid << 64);
    let hi = p3 + (mid >> 64) + ((carry1 as u128) << 64) + (carry2 as u128);

    // Exact 256-bit / 128-bit binary long division: only need quotient to fit in u128
    // (guaranteed since b <= d => (a * b) / d <= a <= u128::MAX).
    let mut rem_hi: u128 = 0;
    let mut rem_lo: u128 = 0;
    let mut q: u128 = 0;
    for bit in (0..256).rev() {
        let next_bit = if bit >= 128 {
            (hi >> (bit - 128)) & 1
        } else {
            (lo >> bit) & 1
        };
        rem_hi = (rem_hi << 1) | (rem_lo >> 127);
        rem_lo = (rem_lo << 1) | next_bit;
        if rem_hi > 0 || rem_lo >= d {
            let (new_lo, borrow) = rem_lo.overflowing_sub(d);
            rem_lo = new_lo;
            rem_hi = rem_hi.wrapping_sub(borrow as u128);
            if bit < 128 {
                q |= 1u128 << bit;
            }
        }
    }
    let rem = rem_lo;
    // Exact HalfEven without overflowing 2*rem: compare rem with d - rem.
    let cmp = rem.cmp(&(d - rem));
    let rounded = match cmp {
        core::cmp::Ordering::Greater => q.checked_add(1)?,
        core::cmp::Ordering::Less => q,
        core::cmp::Ordering::Equal => {
            if q & 1 == 1 {
                q.checked_add(1)?
            } else {
                q
            }
        }
    };
    Some(rounded)
}

/// Independent exact `RemainingCarryingValue` (`HalfEven`) carrying transfer relief
/// (`fa-r8zg.27`): full/final transfer takes the exact remainder.
#[must_use]
pub fn half_even_carrying_relief(
    remaining_base: i128,
    moved_native: i128,
    remaining_native: i128,
) -> Option<i128> {
    if remaining_native <= 0
        || remaining_base < 0
        || moved_native <= 0
        || moved_native > remaining_native
    {
        return None;
    }
    if moved_native == remaining_native {
        return Some(remaining_base);
    }
    let q = mul_div_half_even_u128(
        u128::try_from(remaining_base).ok()?,
        u128::try_from(moved_native).ok()?,
        u128::try_from(remaining_native).ok()?,
    )?;
    i128::try_from(q).ok()
}

/// Independent BLAKE3 length-prefixed domain hash matching `fa_model::domain_digest`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn carrying_transfer_basis_digest(
    source_vid: u128,
    source_digest: &[u8; 32],
    source_ordinal: u16,
    remaining_native: i128,
    remaining_base: i128,
    historical_base: i128,
    valuation_adjustment: i128,
    prior_transfer_vids: &[u128],
) -> [u8; 32] {
    let mut h = crate::blake3::Hasher::new();
    h.update(CARRYING_TRANSFER_BASIS_DOMAIN);
    let mut push = |part: &[u8]| {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        h.update(&len.to_le_bytes());
        h.update(part);
    };
    push(&source_vid.to_le_bytes());
    push(source_digest);
    push(&source_ordinal.to_le_bytes());
    push(&remaining_native.to_le_bytes());
    push(&remaining_base.to_le_bytes());
    push(&historical_base.to_le_bytes());
    push(&valuation_adjustment.to_le_bytes());
    let count = u32::try_from(prior_transfer_vids.len()).unwrap_or(u32::MAX);
    push(&count.to_le_bytes());
    for vid in prior_transfer_vids {
        push(&vid.to_le_bytes());
    }
    h.finalize()
}

/// One retained `CarryingTransfer` step supplied to the offline chain verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineCarryingTransferStep {
    pub entry_vid: u128,
    pub commit_seq: u64,
    pub basis_bytes: Vec<u8>,
    pub leg_base_amounts: Vec<i128>,
    pub rate_doc_oids_count: usize,
    pub has_residual: bool,
}

/// Independently verify one `CarryingTransfer` step against recomputed live
/// source state (`fa-r8zg.27`). Shared by [`verify_carrying_transfer_chain`]
/// and the full functional valuation verifier.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_carrying_transfer_step(
    source_vid: u128,
    source_digest: [u8; 32],
    source_ordinal: u16,
    source_historical_base: i128,
    retained_revaluation_adjustment: i128,
    rem_native: i128,
    rem_base: i128,
    prior_vids: &[u128],
    step: &OfflineCarryingTransferStep,
) -> Result<(i128, i128), ReportError> {
    let fail = |msg: &str| ReportError {
        predicate: "functional_carrying",
        detail: msg.to_string(),
    };
    if step.rate_doc_oids_count != 0 || step.has_residual {
        return Err(fail(
            "CarryingTransfer must not cite Rate documents or carry a conversion residual",
        ));
    }
    let basis = OfflineCarryingTransferBasis::decode(&step.basis_bytes)?;
    if basis.source_vid != source_vid
        || basis.source_digest != source_digest
        || basis.source_ordinal != source_ordinal
    {
        return Err(fail("CarryingTransfer basis does not bind the source leg"));
    }
    if basis.known_at >= step.commit_seq {
        return Err(fail(
            "CarryingTransfer basis known_at must strictly precede its commit_seq",
        ));
    }
    if basis.source_remaining_native != rem_native || basis.source_remaining_base != rem_base {
        return Err(fail(
            "CarryingTransfer basis remaining native/base diverges from recomputed source state",
        ));
    }
    let mut sorted_priors = prior_vids.to_vec();
    sorted_priors.sort_unstable();
    let expected_digest = carrying_transfer_basis_digest(
        source_vid,
        &source_digest,
        source_ordinal,
        rem_native,
        rem_base,
        source_historical_base,
        retained_revaluation_adjustment,
        &sorted_priors,
    );
    if basis.basis_digest != expected_digest {
        return Err(fail("CarryingTransfer basis_digest mismatch"));
    }
    let expected_hist =
        half_even_carrying_relief(source_historical_base, basis.moved_native, rem_native)
            .ok_or_else(|| fail("invalid CarryingTransfer historical relief arithmetic"))?;
    let expected_moved_base = half_even_carrying_relief(rem_base, basis.moved_native, rem_native)
        .ok_or_else(|| fail("invalid CarryingTransfer relief arithmetic"))?;
    let expected_val = expected_moved_base
        .checked_sub(expected_hist)
        .ok_or_else(|| fail("CarryingTransfer valuation split overflow"))?;
    if basis.moved_historical_base != expected_hist
        || basis.moved_valuation_base != expected_val
        || basis.moved_base != expected_moved_base
    {
        return Err(fail(
            "CarryingTransfer moved_historical_base / moved_valuation_base / moved_base diverges from RemainingCarryingValue (HalfEven)",
        ));
    }
    let expected_leg_count = if expected_val == 0 { 2 } else { 4 };
    if step.leg_base_amounts.len() != expected_leg_count
        || step.leg_base_amounts[..2]
            .iter()
            .any(|&amt| amt != expected_hist)
        || (expected_val != 0
            && step.leg_base_amounts[2..4]
                .iter()
                .any(|&amt| amt != expected_val.abs()))
    {
        return Err(fail(
            "CarryingTransfer leg base_amount diverges from recomputed historical / valuation split",
        ));
    }
    Ok((basis.moved_native, expected_moved_base))
}

/// Independently recompute and verify a sequence of `CarryingTransfer`
/// reclassifications against a source foreign-currency leg's initial native
/// amount, historical base amount, and retained revaluation adjustment
/// (`fa-r8zg.27`).
pub fn verify_carrying_transfer_chain(
    source_vid: u128,
    source_digest: [u8; 32],
    source_ordinal: u16,
    source_orig_native: i128,
    source_historical_base: i128,
    retained_revaluation_adjustment: i128,
    steps: &[OfflineCarryingTransferStep],
) -> Result<(i128, i128), ReportError> {
    let fail = |msg: &str| ReportError {
        predicate: "functional_carrying",
        detail: msg.to_string(),
    };
    let mut rem_native = source_orig_native;
    let mut rem_hist = source_historical_base;
    let mut rem_base = source_historical_base
        .checked_add(retained_revaluation_adjustment)
        .ok_or_else(|| fail("source carrying base overflow"))?;
    let mut prior_vids: Vec<u128> = Vec::new();
    let mut total_moved_native = 0i128;
    let mut total_moved_base = 0i128;

    for step in steps {
        let (moved_native, expected_moved_base) = verify_carrying_transfer_step(
            source_vid,
            source_digest,
            source_ordinal,
            rem_hist,
            rem_base - rem_hist,
            rem_native,
            rem_base,
            &prior_vids,
            step,
        )?;
        let moved_hist = half_even_carrying_relief(rem_hist, moved_native, rem_native)
            .ok_or_else(|| fail("invalid CarryingTransfer historical relief arithmetic"))?;
        rem_native -= moved_native;
        rem_hist -= moved_hist;
        rem_base -= expected_moved_base;
        total_moved_native += moved_native;
        total_moved_base += expected_moved_base;
        prior_vids.push(step.entry_vid);
    }
    Ok((total_moved_native, total_moved_base))
}

/// Acceptance test for `fa-r8zg.27`: `fa-verify` independently decodes and
/// recomputes full and multi-step partial `CarryingTransfer` foreign
/// reclassifications (including retained revaluation adjustments) offline, and
/// rejects tampered functional amounts, forged basis digests, attached rate
/// documents, and stale remaining balances.
#[cfg(test)]
#[test]
fn foreign_carrying_transfer_recomputes_offline() {
    let encode_basis = |b: &OfflineCarryingTransferBasis| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(CARRYING_TRANSFER_FORMAT);
        out.extend_from_slice(&b.source_vid.to_le_bytes());
        out.extend_from_slice(&b.source_digest);
        out.extend_from_slice(&b.source_ordinal.to_le_bytes());
        out.extend_from_slice(&b.known_at.to_le_bytes());
        out.extend_from_slice(&b.basis_digest);
        out.extend_from_slice(&b.source_remaining_native.to_le_bytes());
        out.extend_from_slice(&b.source_remaining_base.to_le_bytes());
        out.extend_from_slice(&b.moved_native.to_le_bytes());
        out.extend_from_slice(&b.moved_historical_base.to_le_bytes());
        out.extend_from_slice(&b.moved_valuation_base.to_le_bytes());
        out.extend_from_slice(&b.moved_base.to_le_bytes());
        out.extend_from_slice(&b.remaining_after_native.to_le_bytes());
        out.extend_from_slice(&b.remaining_after_base.to_le_bytes());
        match b.source_valuation_account {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            None => out.push(0),
        }
        match b.destination_valuation_account {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            None => out.push(0),
        }
        out
    };

    let src_vid = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff01u128;
    let src_digest = [0x42u8; 32];
    let src_ord = 0u16;

    // 1. Full transfer after revaluation: 100.00 EUR at 110.00 USD historical + 8.00 USD reval = 118.00 USD (4 legs).
    let full_digest = carrying_transfer_basis_digest(
        src_vid,
        &src_digest,
        src_ord,
        10_000,
        11_800,
        11_000,
        800,
        &[],
    );
    let full_basis = OfflineCarryingTransferBasis {
        source_vid: src_vid,
        source_digest: src_digest,
        source_ordinal: src_ord,
        known_at: 5,
        basis_digest: full_digest,
        source_remaining_native: 10_000,
        source_remaining_base: 11_800,
        moved_native: 10_000,
        moved_historical_base: 11_000,
        moved_valuation_base: 800,
        moved_base: 11_800,
        remaining_after_native: 0,
        remaining_after_base: 0,
        source_valuation_account: Some(0x1205),
        destination_valuation_account: Some(0x1215),
    };
    let full_step = OfflineCarryingTransferStep {
        entry_vid: 0xAA01,
        commit_seq: 6,
        basis_bytes: encode_basis(&full_basis),
        leg_base_amounts: vec![11_000, 11_000, 800, 800],
        rate_doc_oids_count: 0,
        has_residual: false,
    };
    let (moved_n, moved_b) = verify_carrying_transfer_chain(
        src_vid,
        src_digest,
        src_ord,
        10_000,
        11_000,
        800,
        std::slice::from_ref(&full_step),
    )
    .expect("honest full CarryingTransfer verifies offline");
    assert_eq!((moved_n, moved_b), (10_000, 11_800));

    // 2. Multi-step partial transfer: 100.00 EUR (10_001 cents carrying) split 33.33 + 33.33 + 33.34.
    let mut rem_n = 10_000i128;
    let mut rem_b = 10_001i128;
    let mut prior = Vec::new();
    let mut partial_steps = Vec::new();
    for (idx, chunk) in [3_333i128, 3_333, 3_334].into_iter().enumerate() {
        let d = carrying_transfer_basis_digest(
            src_vid,
            &src_digest,
            src_ord,
            rem_n,
            rem_b,
            rem_b,
            0,
            &prior,
        );
        let mb = half_even_carrying_relief(rem_b, chunk, rem_n).expect("relief");
        let b = OfflineCarryingTransferBasis {
            source_vid: src_vid,
            source_digest: src_digest,
            source_ordinal: src_ord,
            known_at: 10 + idx as u64,
            basis_digest: d,
            source_remaining_native: rem_n,
            source_remaining_base: rem_b,
            moved_native: chunk,
            moved_historical_base: mb,
            moved_valuation_base: 0,
            moved_base: mb,
            remaining_after_native: rem_n - chunk,
            remaining_after_base: rem_b - mb,
            source_valuation_account: None,
            destination_valuation_account: None,
        };
        let evid = 0xBB00u128 + idx as u128;
        partial_steps.push(OfflineCarryingTransferStep {
            entry_vid: evid,
            commit_seq: 11 + idx as u64,
            basis_bytes: encode_basis(&b),
            leg_base_amounts: vec![mb, mb],
            rate_doc_oids_count: 0,
            has_residual: false,
        });
        rem_n -= chunk;
        rem_b -= mb;
        prior.push(evid);
    }
    let (sum_n, sum_b) = verify_carrying_transfer_chain(
        src_vid,
        src_digest,
        src_ord,
        10_000,
        10_001,
        0,
        &partial_steps,
    )
    .expect("three-step partial CarryingTransfer verifies offline");
    assert_eq!((sum_n, sum_b), (10_000, 10_001));

    // 3. Planted negative A: one-cent tamper on leg base_amount is rejected.
    let mut tampered_leg = full_step.clone();
    tampered_leg.leg_base_amounts = vec![10_999, 10_999, 800, 800];
    assert!(
        verify_carrying_transfer_chain(
            src_vid,
            src_digest,
            src_ord,
            10_000,
            11_000,
            800,
            &[tampered_leg]
        )
        .is_err()
    );

    // 4. Planted negative B: attaching a Rate document is rejected.
    let mut with_rate = full_step.clone();
    with_rate.rate_doc_oids_count = 1;
    assert!(
        verify_carrying_transfer_chain(
            src_vid,
            src_digest,
            src_ord,
            10_000,
            11_000,
            800,
            &[with_rate]
        )
        .is_err()
    );

    // 5. Planted negative C: forged basis_digest is rejected.
    let mut forged_basis = full_basis.clone();
    forged_basis.basis_digest[0] ^= 0x01;
    let forged_step = OfflineCarryingTransferStep {
        basis_bytes: encode_basis(&forged_basis),
        ..full_step.clone()
    };
    assert!(
        verify_carrying_transfer_chain(
            src_vid,
            src_digest,
            src_ord,
            10_000,
            11_000,
            800,
            &[forged_step]
        )
        .is_err()
    );

    // 6. Planted negative D: forged caller-typed moved_base inside partial step is rejected.
    let mut bad_partial = partial_steps.clone();
    let mut b0 = OfflineCarryingTransferBasis::decode(&bad_partial[0].basis_bytes).unwrap();
    b0.moved_historical_base += 1;
    b0.moved_base += 1;
    b0.remaining_after_base -= 1;
    bad_partial[0].basis_bytes = encode_basis(&b0);
    bad_partial[0].leg_base_amounts = vec![b0.moved_historical_base, b0.moved_historical_base];
    assert!(
        verify_carrying_transfer_chain(
            src_vid,
            src_digest,
            src_ord,
            10_000,
            10_001,
            0,
            &bad_partial
        )
        .is_err()
    );
}

/// Offline portability classification of a FrankenAccounting certificate family (`fa-oimc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificatePortability {
    /// Independently verifiable offline by `fa-verify` from a self-contained bundle.
    Portable { verifier: &'static str },
    /// Explicitly book-only: must be replayed against its retained book via `fa replay`.
    BookOnly { reason: &'static str },
}

/// Canonical entry in the certificate-family portability catalog (`fa-oimc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateFamilySpec {
    pub family: &'static str,
    pub format_prefixes: &'static [&'static [u8]],
    pub portability: CertificatePortability,
}

/// Complete catalog of all 25 FrankenAccounting certificate families (`fa-oimc`):
/// every family is either independently verifiable offline by `fa-verify` or
/// explicitly named as book-only with a concrete reason.
pub const CERTIFICATE_FAMILIES: &[CertificateFamilySpec] = &[
    CertificateFamilySpec {
        family: "native",
        format_prefixes: &[b"fa:report-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_report_bundle",
        },
    },
    CertificateFamilySpec {
        family: "summary",
        format_prefixes: &[b"fa:summary-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_summary_bundle",
        },
    },
    CertificateFamilySpec {
        family: "effective-date-aging",
        format_prefixes: &[b"fa:aging-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_aging_bundle",
        },
    },
    CertificateFamilySpec {
        family: "lots",
        format_prefixes: &[b"fa:lots-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_lots_bundle",
        },
    },
    CertificateFamilySpec {
        family: "due-date-aging",
        format_prefixes: &[b"fa:due-date-aging-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_due_date_aging_bundle",
        },
    },
    CertificateFamilySpec {
        family: "roll-forward",
        format_prefixes: &[b"fa:roll-forward-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_roll_forward_bundle",
        },
    },
    CertificateFamilySpec {
        family: "equity-roll-forward",
        format_prefixes: &[b"fa:equity-roll-forward-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_equity_roll_forward_bundle",
        },
    },
    CertificateFamilySpec {
        family: "equity-roll-forward-diff",
        format_prefixes: &[b"fa:equity-roll-forward-diff-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_equity_roll_forward_diff_bundle",
        },
    },
    CertificateFamilySpec {
        family: "external-feed-reconciliation",
        format_prefixes: &[b"fa:external-feed-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_external_feed_bundle",
        },
    },
    CertificateFamilySpec {
        family: "native-subledger-reconciliation",
        format_prefixes: &[b"fa:native-subledger-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_native_subledger_bundle",
        },
    },
    CertificateFamilySpec {
        family: "cash-flow",
        format_prefixes: &[b"fa:cash-flow-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_cash_flow_bundle",
        },
    },
    CertificateFamilySpec {
        family: "indirect-cash-flow",
        format_prefixes: &[b"fa:indirect-cash-flow-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_indirect_cash_flow_bundle",
        },
    },
    CertificateFamilySpec {
        family: "aging-reconciliation",
        format_prefixes: &[b"fa:aging-reconciliation-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_aging_reconciliation_bundle",
        },
    },
    CertificateFamilySpec {
        family: "due-date-aging-reconciliation",
        format_prefixes: &[b"fa:due-date-aging-reconciliation-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_due_date_aging_reconciliation_bundle",
        },
    },
    CertificateFamilySpec {
        family: "procedure",
        format_prefixes: &[b"fa:procedure-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_procedure_bundle",
        },
    },
    CertificateFamilySpec {
        family: "statement-diff",
        format_prefixes: &[
            b"fa:statement-diff-certificate:v",
            b"fa:functional-statement-diff-certificate:v",
            b"fa:custom-statement-diff-certificate:v",
            b"fa:functional-custom-statement-diff-certificate:v",
        ],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_statement_diff_bundle",
        },
    },
    CertificateFamilySpec {
        family: "statement-trace",
        format_prefixes: &[
            b"fa:statement-trace-certificate:v",
            b"fa:functional-statement-trace-certificate:v",
            b"fa:custom-statement-trace-certificate:v",
            b"fa:functional-custom-statement-trace-certificate:v",
        ],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_statement_trace_bundle",
        },
    },
    CertificateFamilySpec {
        family: "aging-portfolio",
        format_prefixes: &[b"fa:aging-portfolio-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_aging_portfolio_bundle",
        },
    },
    CertificateFamilySpec {
        family: "split-cash-flow",
        format_prefixes: &[b"fa:cash-flow-split-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_cash_flow_split_bundle",
        },
    },
    CertificateFamilySpec {
        family: "policy-cash-flow",
        format_prefixes: &[b"fa:cash-flow-policy-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::verify_cash_flow_policy_bundle",
        },
    },
    CertificateFamilySpec {
        family: "scenario-diff",
        format_prefixes: &[b"fa:scenario-diff-certificate:v"],
        portability: CertificatePortability::Portable {
            verifier: "fa_verify::report::scenario::verify_scenario_diff_bundle",
        },
    },
    CertificateFamilySpec {
        family: "draft-diff",
        format_prefixes: &[b"fa:draft-diff-certificate:v"],
        portability: CertificatePortability::BookOnly {
            reason: "replays an unpromoted draft rehearsal against the live book's draft store; no standalone portable bundle producer exists",
        },
    },
    CertificateFamilySpec {
        family: "close-run-rehearsal",
        format_prefixes: &[b"fa:close-run-rehearsal-certificate:v"],
        portability: CertificatePortability::BookOnly {
            reason: "rehearses a reviewed close-run task graph against the live book; replay against the retained book via `fa replay`",
        },
    },
    CertificateFamilySpec {
        family: "query",
        format_prefixes: &[b"fa:query-certificate:v"],
        portability: CertificatePortability::BookOnly {
            reason: "replays a GQL profile query against the retained book's graph store; no standalone portable bundle producer exists",
        },
    },
    CertificateFamilySpec {
        family: "access-log",
        format_prefixes: &[b"fa:access-log-certificate:v"],
        portability: CertificatePortability::BookOnly {
            reason: "replays a private access-log selection against the retained book's access stream; never exported as a public portable report bundle",
        },
    },
];

/// Look up a certificate family's offline portability specification by canonical family name.
#[must_use]
pub fn certificate_family_portability(family: &str) -> Option<&'static CertificateFamilySpec> {
    CERTIFICATE_FAMILIES
        .iter()
        .find(|spec| spec.family == family)
}

/// Classify a certificate format tag into its canonical [`CertificateFamilySpec`].
#[must_use]
pub fn classify_certificate_tag(tag: &[u8]) -> Option<&'static CertificateFamilySpec> {
    CERTIFICATE_FAMILIES.iter().find(|spec| {
        spec.format_prefixes
            .iter()
            .any(|prefix| tag.starts_with(prefix))
    })
}

/// Check whether `tag` belongs to an offline-portable certificate family; refuses
/// explicitly named book-only families with their reason and refuses unknown tags.
pub fn require_portable_certificate_tag(
    tag: &[u8],
) -> Result<&'static CertificateFamilySpec, ReportError> {
    let Some(spec) = classify_certificate_tag(tag) else {
        return Err(ReportError {
            predicate: "certificate_portability",
            detail: format!(
                "unregistered certificate format tag: {}",
                String::from_utf8_lossy(tag)
            ),
        });
    };
    match spec.portability {
        CertificatePortability::Portable { .. } => Ok(spec),
        CertificatePortability::BookOnly { reason } => Err(ReportError {
            predicate: "certificate_portability",
            detail: format!(
                "certificate family `{}` is book-only and has no offline portable verifier: {reason}",
                spec.family
            ),
        }),
    }
}

#[cfg(test)]
#[test]
fn every_certificate_family_is_portable_or_named_as_book_only() {
    use std::collections::BTreeSet;

    // Exact canonical roster of all 25 ReportArtifactFamily names.
    const ALL_FAMILIES: &[&str] = &[
        "native",
        "summary",
        "effective-date-aging",
        "lots",
        "due-date-aging",
        "roll-forward",
        "equity-roll-forward",
        "equity-roll-forward-diff",
        "external-feed-reconciliation",
        "native-subledger-reconciliation",
        "cash-flow",
        "indirect-cash-flow",
        "aging-reconciliation",
        "due-date-aging-reconciliation",
        "procedure",
        "statement-diff",
        "statement-trace",
        "aging-portfolio",
        "split-cash-flow",
        "policy-cash-flow",
        "scenario-diff",
        "draft-diff",
        "close-run-rehearsal",
        "query",
        "access-log",
    ];

    assert_eq!(CERTIFICATE_FAMILIES.len(), ALL_FAMILIES.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_prefixes = BTreeSet::new();
    let mut portable_count = 0usize;
    let mut book_only_count = 0usize;

    for &family in ALL_FAMILIES {
        assert!(seen_names.insert(family), "duplicate family {family}");
        let spec = certificate_family_portability(family)
            .unwrap_or_else(|| panic!("family `{family}` missing from CERTIFICATE_FAMILIES"));
        assert!(!spec.format_prefixes.is_empty(), "{family}");
        for &prefix in spec.format_prefixes {
            assert!(
                seen_prefixes.insert(prefix),
                "duplicate format prefix {:?}",
                String::from_utf8_lossy(prefix)
            );
            let mut sample_tag = prefix.to_vec();
            sample_tag.push(b'1');
            assert_eq!(
                classify_certificate_tag(&sample_tag),
                Some(spec),
                "tag {:?} did not classify to {family}",
                String::from_utf8_lossy(&sample_tag)
            );
            match spec.portability {
                CertificatePortability::Portable { verifier } => {
                    assert!(
                        verifier.starts_with("fa_verify::report::"),
                        "{family}: invalid verifier `{verifier}`"
                    );
                    assert_eq!(
                        require_portable_certificate_tag(&sample_tag).expect("portable"),
                        spec
                    );
                }
                CertificatePortability::BookOnly { reason } => {
                    assert!(
                        !reason.trim().is_empty(),
                        "{family}: empty book-only reason"
                    );
                    let err = require_portable_certificate_tag(&sample_tag)
                        .expect_err("book-only family must not pass portable check");
                    let msg = err.to_string();
                    assert!(
                        msg.contains("book-only") && msg.contains(family),
                        "{family}: unexpected book-only error: {msg}"
                    );
                }
            }
        }
        match spec.portability {
            CertificatePortability::Portable { .. } => portable_count += 1,
            CertificatePortability::BookOnly { .. } => book_only_count += 1,
        }
    }
    assert_eq!(portable_count, 21);
    assert_eq!(book_only_count, 4);

    // Real compiled wire constants in fa-verify classify to their expected Portable families.
    for (tag, expected_family) in [
        (certificate::CERTIFICATE_FORMAT.as_slice(), "native"),
        (
            certificate::FUNCTIONAL_CERTIFICATE_FORMAT.as_slice(),
            "native",
        ),
        (summary::CERTIFICATE_FORMAT, "summary"),
        (due_date::CERTIFICATE_FORMAT, "due-date-aging"),
        (lots::CERTIFICATE_FORMAT, "lots"),
        (lots::CERTIFICATE_FORMAT_V2, "lots"),
        (roll_forward::CERTIFICATE_FORMAT, "roll-forward"),
        (equity::CERTIFICATE_FORMAT, "equity-roll-forward"),
        (cash_flow::FORMAT, "cash-flow"),
        (reconciliation::CERTIFICATE_FORMAT, "aging-reconciliation"),
        (
            due_date_reconciliation::CERTIFICATE_FORMAT,
            "due-date-aging-reconciliation",
        ),
    ] {
        let spec = require_portable_certificate_tag(tag).expect("compiled tag must be portable");
        assert_eq!(spec.family, expected_family);
    }

    // Planted negative: an unknown/unregistered certificate tag is refused rather than defaulted.
    assert!(classify_certificate_tag(b"fa:unknown-certificate:v1").is_none());
    let err = require_portable_certificate_tag(b"fa:unknown-certificate:v1")
        .expect_err("unknown certificate tag must be refused");
    assert!(err.to_string().contains("unregistered"), "{err}");
}
