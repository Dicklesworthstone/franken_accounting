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
mod dimension;
mod dispatch_open_items;
mod dispatch_roll_forward;
mod dispatch_statements;
mod due_date;
mod due_date_reconciliation;
mod equity;
mod equity_diff;
mod explain;
mod external_feed;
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
pub(crate) use metadata::{DeclaredAccount, declared_chart, extract_entry_id};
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
    VerifiedProcedure, VerifiedProcedureFinding, VerifiedProcedureParameters,
    VerifiedProcedureStatistic,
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
    let minor = r.u16("report_bundle.minor")?;
    if !matches!(major, 1..=3) || minor > 1 {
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
    // and policy cash flow has one direct-cash source over a roll-forward.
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
    let split_cash = if cash_flow_split::recognizes(cash_certificate_bytes) {
        Some(cash_flow_split::decode(cash_certificate_bytes)?)
    } else {
        None
    };
    let cash_bytes = cash_policy
        .as_ref()
        .map_or(cash_certificate_bytes, |value| value.source);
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
    if let Some(before) = &before_statement {
        statement_diff::bind(before, &cert)?;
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
        Selection::Consolidation(_) | Selection::DeclaredConsolidation(_)
    );
    if (cert.functional || is_consolidation) != (major == 3) {
        return Err(failed(
            "supported_report",
            "functional v5/v10/v12/v13 and consolidation v6/v7/v14/v15 certificates require version-3 bundles; v1/v2 report semantics are unchanged",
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
                .map_err(|e| failed("record_derivation", format!("{e:?}")))?,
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
    if minor == 1 {
        let n = r.count(records.len(), 12, "report_bundle.source_manifests")?;
        // Minor 1 canonically denotes a nonempty source-manifest closure.
        // The checkpoint and certificate authenticate the accounting inputs,
        // but do not authorize an alternate encoding of the transport itself.
        if n == 0 {
            return Err(failed(
                "supported_report",
                "report bundle minor 1 requires migration source manifests; use minor 0 when no source witness is needed",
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
    let historical = historical_inputs(&cert, &prefix.envelopes, &records, &bodies)?;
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
        .map(|selection| historical.dimension_history.select(selection))
        .transpose()?;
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
    };
    if matches!(
        ctx.cert.selection,
        Selection::Consolidation(_) | Selection::DeclaredConsolidation(_)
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
