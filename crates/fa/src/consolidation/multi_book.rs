//! Shared multi-book consolidation, including current-rate translation.
//!
//! The source adapter supplies complete, authenticated member folds and the
//! historical equity layers and opening translation it retained. This module
//! checks that those layers reconcile to the supplied source, delegates FX to
//! the existing registered current-rate calculator, then invokes Concordat's
//! mapped multi-book engine. It performs no I/O and grants no posting authority.
//! In particular, its report-only CTA row is not an admissible journal entry.
//!
//! Assets and liabilities use closing rates, income uses the period average,
//! equity/dividends use their historical rate documents, and opening retained
//! earnings retain their reporting-currency carrying value. Both unclosed and
//! fully closed income populations are supported. Previously unclosed earnings
//! must reconcile to the authenticated opening carry; fully closed populations
//! must have zero stock on every income account. Intercompany contributions are
//! translated separately from the remainder of their account, so rounding is
//! explicit at each named contribution and each contribution is consumed once.
//!
//! Revenue/expense pairs retain their own opening translation attribution.
//! Current income uses the selected interval's average rate; prior income is
//! carried at its previously translated amount and eliminated in earned equity.
//! Authenticated Closing attribution follows each pair into retained earnings
//! without reopening the source's nominal accounts or changing its NCI basis.
//! Mixed current-period foreign closing and reversals of Closing entries need
//! a more complete source classification and remain explicit refusals.
//!
//! Historical dividend layers remain part of the complete gross equity source.
//! Only current dividend movements are translated; prior distributions are
//! already included in the retained earnings opening. Dividend-income
//! eliminations between group members require their own supported pair basis.

#![deny(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, BTreeSet};

use fa_concordat::ConcordatError;
use fa_journal::{FxLawId, FxRateDocument};
use fa_model::{EncodeError, Id128, Oid, Writer, domain_digest};
use fa_money::rate::ArithmeticBudget;
use fa_money::unit::UnitKind;
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_registers::{
    TRANSACTION_AMOUNT_DOMAIN, TransactionAmount, TranslatedStatement, TranslationInputLine,
    TranslationItemKind,
};
pub use fa_statements::{Account, AccountBalance};
use fa_time::DateDay;
use fgdb_types::VId;

mod closing;

pub use closing::{
    IntercompanyClosingAttribution, MemberIncomeClosing, ReportingConsolidationOptions,
    consolidate_multi_book_with_closing, verify_multi_book_run_with_closing,
};

pub use fa_concordat::OwnershipSpec;
pub use fa_concordat::multi_book::{
    AccountMapping, AcquisitionAllocation, AcquisitionComponent, BookMemberInput, BookSnapshot,
    ChartMapping, GroupAdjustmentMember, GroupAdjustments, IntercompanyStockAttribution,
    IntercompanyValuationPart, MemberBinding, MemberIntercompanyContribution,
    MultiBookConsolidationInput, MultiBookConsolidationOptions, MultiBookConsolidationRun,
    OpeningIntercompanyContribution, OwnershipPartitionWitness, consolidate_multi_book,
    verify_multi_book_run, verify_ownership_partition,
};

pub const TRANSLATED_MULTI_BOOK_FORMAT: &[u8] = b"fa:translated-multi-book-consolidation:v1";
const TRANSLATION_PLAN_FORMAT: &[u8] = b"fa:multi-book-translation-plan:v1";
const CTA_ACCOUNT_DOMAIN: &[u8] = b"fa:multi-book-cta-report-account:v1";
const MAX_TRANSLATION_LAYERS: usize = 65_536;
const MAX_TRANSLATION_RECORDS: usize = 131_072;
const MAX_INTERCOMPANY_OPENINGS: usize = 4096;
const INTERCOMPANY_CARRY_FORMAT: &[u8] = b"fa:intercompany-translation-carry:v1";
const EQUITY_MOVEMENT_FORMAT: &[u8] = b"fa:equity-translation-movement-dates:v1";
/// Additive plan suffix naming pair amounts the counterparty recorded in the
/// reporting currency (`fa-zx30`). Absent when no plan has any.
const TRANSACTION_AMOUNT_FORMAT: &[u8] = b"fa:intercompany-transaction-amounts:v1";

/// The exact inputs to the source commitment, before translation changes
/// balances and introduces a synthetic CTA account. Empty frames denote
/// absent layers. The native run already validated these same inputs.
pub(super) fn source_evidence(
    input: &MultiBookConsolidationInput,
    adjustments: Option<&GroupAdjustments>,
    closings: &[MemberIncomeClosing],
) -> Result<Vec<u8>, ConcordatError> {
    let mut writer = Writer::new();
    writer.bytes(&input.canonical_bytes()?);
    if let Some(rows) = adjustments {
        writer.bytes(&input.canonical_adjustments(rows)?);
    } else {
        writer.bytes(&[]);
    }
    if closings.is_empty() {
        writer.bytes(&[]);
    } else {
        let prior = match adjustments {
            Some(rows) => input.digest_with_adjustments(rows)?,
            None => input.digest()?,
        };
        writer.bytes(&closing::source_bytes(prior, closings)?);
    }
    writer.finish().map_err(|error| invalid(error.to_string()))
}

/// Whether the member's selected income has already been closed to retained
/// earnings in its stock fold. Closing entries never enter the income fold.
/// Prior unclosed earnings join the opening carrying value and are presented
/// as retained earnings, keeping the reported income specific to its interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomeCloseState {
    Unclosed,
    Closed,
}

/// A historical equity or dividend component, in the member's functional unit.
/// Signed amounts are debit-positive. The adapter must authenticate the layer's
/// historical and activity dates; the engine proves its amount against the
/// member's stock. A reversal keeps its original historical rate but changes
/// equity in the period of its own activity date. Prior dividend movements are
/// retained for source coverage, while their translated effect is carried in
/// opening retained earnings instead of being translated a second time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityTranslationLayer {
    pub account_id: u128,
    pub historical_date: DateDay,
    pub activity_date: DateDay,
    pub net: i128,
    pub dividend: bool,
}

/// Prior translated carrying amounts. `source_digest` commits to the opening
/// evidence, not a newly asserted rate. At inception all three amounts are zero
/// and the digest identifies the authenticated opening source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslationOpening {
    pub source_digest: Oid,
    pub retained_earnings_functional_credit: i128,
    pub retained_earnings_reporting_credit: i128,
    pub cumulative_cta_credit: i128,
}

/// One income pair's cumulative opening attribution, retained separately from
/// unrelated earnings. Signed amounts are debit-positive. The source adapter
/// authenticates this predecessor and its immutable association; the shared
/// engine checks its identity and functional amount against the selected pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyTranslationCarry {
    pub pair_key: String,
    pub account_id: u128,
    pub counterparty_entity: Id128,
    pub functional_net: i128,
    pub reporting_net: i128,
}

/// Translation instructions for exactly one foreign-functional member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentRateMemberTranslation {
    pub entity_id: Id128,
    /// Member-local retained earnings leaf, explicitly mapped to the group.
    pub retained_earnings_account_id: u128,
    /// Group-chart equity leaf receiving the report's cumulative CTA.
    pub cta_account_id: u128,
    pub income_close_state: IncomeCloseState,
    pub opening: TranslationOpening,
    pub intercompany_opening: Vec<IntercompanyTranslationCarry>,
    pub equity_layers: Vec<EquityTranslationLayer>,
    pub closing_rate: FxRateDocument,
    pub average_rate: FxRateDocument,
    pub historical_rates: Vec<FxRateDocument>,
    /// Pairs whose reporting amounts the counterparty's journal already
    /// holds (`fa-zx30`). Empty keeps the plan's earlier encoding.
    pub transaction_amounts: Vec<PairTransactionAmount>,
}

/// A group transaction the counterparty member recorded in the reporting
/// currency itself (`fa-zx30`, ASC 830-30-45-10, IAS 21.21-22, 21.45). When
/// both journals record the same amount in the same transaction currency, this
/// foreign member's side takes minus the counterparty's reporting amounts
/// instead of a rate conversion, so the pair eliminates exactly; the
/// translation adjustment absorbs the difference. Signed debit-positive in the
/// reporting unit. A revenue/expense pair uses only `income_net`. When this
/// member also holds an FX valuation part for the pair (a balance in a
/// currency other than its own, revalued per item), the valuation line is
/// converted at the closing rate like any other line and the pair's own line
/// takes the rest, so the item is translated once. The translation plan
/// commits to that rest, so an offline check of the plan needs no rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairTransactionAmount {
    pub pair_key: String,
    pub kind: fa_concordat::IntercompanyPairKind,
    pub stock_net: i128,
    pub income_net: i128,
    /// Source digest of the counterparty's pair that holds these amounts.
    pub evidence: [u8; 32],
}

/// Member-specific FX result and the functional carrying amount needed for
/// the next period. All rate selections and the full CTA roll-forward remain
/// visible alongside the consolidated result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberTranslationResult {
    pub entity_id: Id128,
    pub ending_retained_earnings_functional_credit: i128,
    pub intercompany_carry: Vec<IntercompanyTranslationCarry>,
    pub statement: TranslatedStatement,
}

/// A replayable computation over supplied source evidence. This is not a
/// retained native-book certificate and cannot authorize a journal posting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslatedMultiBookRun {
    pub source_input_digest: Oid,
    pub translation_plan_digest: Oid,
    pub translations: Vec<MemberTranslationResult>,
    pub group: MultiBookConsolidationRun,
}

fn invalid(message: impl Into<String>) -> ConcordatError {
    ConcordatError::Input(format!("multi-book translation: {}", message.into()))
}

fn add(left: i128, right: i128, what: &'static str) -> Result<i128, ConcordatError> {
    left.checked_add(right)
        .ok_or(ConcordatError::Overflow(what))
}

fn sub(left: i128, right: i128, what: &'static str) -> Result<i128, ConcordatError> {
    left.checked_sub(right)
        .ok_or(ConcordatError::Overflow(what))
}

fn magnitude(net: i128) -> Result<i128, ConcordatError> {
    net.checked_abs()
        .ok_or(ConcordatError::Overflow("translation amount magnitude"))
}

fn nets(rows: &[AccountBalance]) -> Result<BTreeMap<u128, i128>, ConcordatError> {
    rows.iter()
        .map(|row| {
            Ok((
                row.account_id,
                sub(row.debits, row.credits, "source account net")?,
            ))
        })
        .collect()
}

fn append_line(
    lines: &mut Vec<TranslationInputLine>,
    account: u128,
    kind: TranslationItemKind,
    net: i128,
    functional_unit: UnitId,
    current: bool,
    transaction_amount: Option<TransactionAmount>,
) -> Result<(), ConcordatError> {
    if net != 0 {
        lines.push(TranslationInputLine {
            account: VId(account),
            kind,
            side: if net > 0 { Side::Debit } else { Side::Credit },
            functional_amount: Amount::new(functional_unit, magnitude(net)?),
            is_current_period_activity: current,
            transaction_amount,
        });
    }
    Ok(())
}

/// A pair line taking the counterparty's recorded reporting amount. Both must
/// be zero, or nonzero on the same side.
fn recorded_line(
    pair_key: &str,
    functional_net: i128,
    reporting_net: i128,
    reporting_unit: UnitId,
    evidence: [u8; 32],
) -> Result<Option<TransactionAmount>, ConcordatError> {
    if functional_net == 0 && reporting_net == 0 {
        return Ok(None);
    }
    if functional_net.signum() != reporting_net.signum() {
        return Err(invalid(format!(
            "pair {pair_key}: the counterparty recorded {reporting_net} in the reporting currency where this member's functional amount is {functional_net}; both must be on the same side"
        )));
    }
    Ok(Some(TransactionAmount {
        reporting: Amount::new(reporting_unit, magnitude(reporting_net)?),
        evidence,
    }))
}

/// Recorded reporting amounts of this member's pairs, keyed by pair.
fn recorded_amounts<'a>(
    member: &BookMemberInput,
    plan: &'a CurrentRateMemberTranslation,
) -> Result<BTreeMap<&'a str, &'a PairTransactionAmount>, ConcordatError> {
    let mut recorded = BTreeMap::new();
    for row in &plan.transaction_amounts {
        if !member.intercompany.iter().any(|pair| {
            pair.pair_key == row.pair_key
                && pair.kind == row.kind
                && (pair.valuation.is_none()
                    || pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalReceivablePayable)
        }) || recorded.insert(row.pair_key.as_str(), row).is_some()
        {
            return Err(invalid(format!(
                "recorded amounts for pair {} must name, once, one of the member's pairs of that kind; only a receivable or payable carries a valuation part",
                row.pair_key
            )));
        }
    }
    Ok(recorded)
}

fn append_balance(
    balances: &mut BTreeMap<u128, (i128, i128)>,
    account: u128,
    net: i128,
) -> Result<(), ConcordatError> {
    if net == 0 {
        return Ok(());
    }
    let row = balances.entry(account).or_default();
    let column = if net > 0 { &mut row.0 } else { &mut row.1 };
    *column = add(*column, magnitude(net)?, "translated account gross")?;
    Ok(())
}

fn balances(rows: BTreeMap<u128, (i128, i128)>, unit_id: u32) -> Vec<AccountBalance> {
    rows.into_iter()
        .map(|(account_id, (debits, credits))| AccountBalance {
            account_id,
            unit_id,
            debits,
            credits,
        })
        .collect()
}

fn translated_net(amount: Amount, side: Side) -> Result<i128, ConcordatError> {
    match side {
        Side::Debit => Ok(amount.mantissa),
        Side::Credit => sub(0, amount.mantissa, "translated credit sign"),
    }
}

fn convert_contribution(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    net: i128,
    functional: UnitId,
    reporting: UnitId,
    document: &FxRateDocument,
    units: &UnitRegistry,
) -> Result<i128, ConcordatError> {
    let rate = document
        .to_rate(budget)
        .map_err(|error| invalid(error.to_string()))?;
    let amount = Amount::new(functional, magnitude(net)?)
        .convert(budget, reporting, &rate, document.rounding, units)
        .map_err(|error| invalid(error.to_string()))?;
    translated_net(amount, if net >= 0 { Side::Debit } else { Side::Credit })
}

/// Plans whose recorded pairs also hold an FX valuation part, with each such
/// row reduced to what the pair's own line carries: the counterparty's amount
/// less the valuation part at the closing rate (`fa-zx30`). The valuation line
/// is converted on its own, as every line is, so the two lines together carry
/// the counterparty's amount exactly. `None` when no row needs it. Rows are
/// visited by member and pair key, so the budget is spent in one order.
fn item_amounts(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
) -> Result<Option<Vec<CurrentRateMemberTranslation>>, ConcordatError> {
    let members: BTreeMap<_, _> = input
        .members
        .iter()
        .map(|member| (member.entity_id, member))
        .collect();
    let mut order: Vec<_> = (0..plans.len()).collect();
    order.sort_by_key(|&index| plans[index].entity_id);
    let mut derived: Option<Vec<CurrentRateMemberTranslation>> = None;
    for index in order {
        let plan = &plans[index];
        let Some(member) = members.get(&plan.entity_id) else {
            continue;
        };
        let mut rows: Vec<_> = plan.transaction_amounts.iter().enumerate().collect();
        rows.sort_by(|left, right| left.1.pair_key.cmp(&right.1.pair_key));
        for (row_index, row) in rows {
            let Some(part) = member
                .intercompany
                .iter()
                .find(|pair| {
                    pair.pair_key == row.pair_key
                        && pair.kind == row.kind
                        && pair.kind
                            == fa_concordat::IntercompanyPairKind::ReciprocalReceivablePayable
                })
                .and_then(|pair| pair.valuation.as_ref())
            else {
                continue;
            };
            let (functional, reporting) =
                (UnitId(member.functional_unit), UnitId(input.reporting_unit));
            let stock = convert_contribution(
                budget,
                part.stock_net,
                functional,
                reporting,
                &plan.closing_rate,
                units,
            )?;
            let income = convert_contribution(
                budget,
                part.income_net,
                functional,
                reporting,
                &plan.closing_rate,
                units,
            )?;
            let copy = derived.get_or_insert_with(|| plans.to_vec());
            let target = &mut copy[index].transaction_amounts[row_index];
            target.stock_net = sub(target.stock_net, stock, "recorded pair item stock")?;
            target.income_net = sub(target.income_net, income, "recorded pair item income")?;
        }
    }
    Ok(derived)
}

fn require_currency(units: &UnitRegistry, id: u32) -> Result<(), ConcordatError> {
    match units.get(UnitId(id)) {
        Some(unit) if matches!(unit.kind, UnitKind::Currency { .. }) => Ok(()),
        _ => Err(invalid(format!("unit {id} is not a registered currency"))),
    }
}

/// Canonical typed options for translated multi-book consolidation (`fa-r8zg.2`),
/// unifying optional group top-side adjustments and authenticated closing
/// attribution through one reachable entry point.
#[derive(Clone, Copy, Debug, Default)]
pub struct TranslatedConsolidationOptions<'a> {
    pub adjustments: Option<&'a GroupAdjustments>,
    pub closings: &'a [MemberIncomeClosing],
}

/// Exact Čech cocycle / CTA balance-sheet closure witness for one translated member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CocycleMemberAudit {
    pub entity_id: Id128,
    pub expected_cta_mantissa: i128,
    pub observed_cta_mantissa: i128,
    pub delta_cta_mantissa: i128,
    pub line_count: usize,
}

/// Complete exact Čech cocycle & commutator residual audit over a translated
/// multi-book consolidation run (zero floats, checked `i128` arithmetic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CocycleAuditReport {
    pub run_digest: Oid,
    pub source_input_digest: Oid,
    pub group_input_digest: Oid,
    pub members: Vec<CocycleMemberAudit>,
}

/// Independently audit exact Čech cocycle / CTA conservation across every
/// translated member of a [`TranslatedMultiBookRun`] (`fa-r8zg.2`), checking:
/// 1. Exact per-kind line footing (`Asset`, `Liability`, `ContributedEquity`,
///    `Revenue`, `Expense`, `Dividend`) against reported statement totals;
/// 2. Exact net-income and retained-earnings roll-forward conservation;
/// 3. Exact CTA roll-forward decomposition (`delta_cta == opening + income_spread + equity_dividend_spread`)
///    and balance-sheet closure (`assets - liabilities == contributed + ending_re + ending_cta`).
pub fn audit_translated_cocycle(
    run: &TranslatedMultiBookRun,
) -> Result<CocycleAuditReport, ConcordatError> {
    let run_digest = run
        .digest()
        .map_err(|e| invalid(format!("translated run digest encode failed: {e}")))?;
    let mut members = Vec::with_capacity(run.translations.len());
    for tr in &run.translations {
        let st = &tr.statement;
        let mut assets = 0i128;
        let mut liabilities = 0i128;
        let mut contributed = 0i128;
        let mut revenue = 0i128;
        let mut expense = 0i128;
        let mut dividends = 0i128;
        for line in &st.lines {
            let rep = line.reporting_amount.mantissa;
            match (line.kind, line.side) {
                (TranslationItemKind::Asset, Side::Debit) => {
                    assets = add(assets, rep, "cocycle assets")?;
                }
                (TranslationItemKind::Asset, Side::Credit) => {
                    assets = sub(assets, rep, "cocycle assets")?;
                }
                (TranslationItemKind::Liability, Side::Credit) => {
                    liabilities = add(liabilities, rep, "cocycle liabilities")?;
                }
                (TranslationItemKind::Liability, Side::Debit) => {
                    liabilities = sub(liabilities, rep, "cocycle liabilities")?;
                }
                (TranslationItemKind::ContributedEquity { .. }, Side::Credit) => {
                    contributed = add(contributed, rep, "cocycle contributed equity")?;
                }
                (TranslationItemKind::ContributedEquity { .. }, Side::Debit) => {
                    contributed = sub(contributed, rep, "cocycle contributed equity")?;
                }
                (TranslationItemKind::Revenue, Side::Credit) => {
                    revenue = add(revenue, rep, "cocycle revenue")?;
                }
                (TranslationItemKind::Revenue, Side::Debit) => {
                    revenue = sub(revenue, rep, "cocycle revenue")?;
                }
                (TranslationItemKind::Expense, Side::Debit) => {
                    expense = add(expense, rep, "cocycle expense")?;
                }
                (TranslationItemKind::Expense, Side::Credit) => {
                    expense = sub(expense, rep, "cocycle expense")?;
                }
                (TranslationItemKind::Dividend { .. }, Side::Debit) => {
                    dividends = add(dividends, rep, "cocycle dividends")?;
                }
                (TranslationItemKind::Dividend { .. }, Side::Credit) => {
                    dividends = sub(dividends, rep, "cocycle dividends")?;
                }
            }
        }
        let member_hex = format!("{:032x}", u128::from_be_bytes(tr.entity_id.0));
        if assets != st.total_assets_reporting
            || liabilities != st.total_liabilities_reporting
            || contributed != st.total_contributed_equity_reporting
            || revenue != st.total_revenue_reporting
            || expense != st.total_expense_reporting
            || dividends != st.total_dividends_reporting
        {
            return Err(invalid(format!(
                "cocycle footing mismatch for member_id={member_hex} run_digest={:02x?}",
                &run_digest.0[..4],
            )));
        }
        let expected_ni = sub(revenue, expense, "cocycle net income")?;
        if expected_ni != st.translated_net_income_reporting {
            return Err(invalid(format!(
                "cocycle net income mismatch for member_id={member_hex}: expected={expected_ni} observed={}",
                st.translated_net_income_reporting,
            )));
        }
        let expected_re = sub(
            add(
                st.prior_retained_earnings_reporting,
                expected_ni,
                "cocycle retained earnings before dividends",
            )?,
            dividends,
            "cocycle ending retained earnings",
        )?;
        if expected_re != st.ending_retained_earnings_reporting {
            return Err(invalid(format!(
                "cocycle retained earnings mismatch for member_id={member_hex}: expected={expected_re} observed={}",
                st.ending_retained_earnings_reporting,
            )));
        }
        let net_assets = sub(assets, liabilities, "cocycle net assets")?;
        let non_cta_equity = add(contributed, expected_re, "cocycle non-CTA equity")?;
        let expected_cta = sub(net_assets, non_cta_equity, "cocycle expected CTA")?;
        let cta = &st.cta_schedule;
        if expected_cta != cta.ending_cumulative_cta_credit {
            return Err(invalid(format!(
                "cocycle CTA conservation defect for member_id={member_hex}: expected_cta_mantissa={expected_cta} observed_cta_mantissa={} input_digest={:02x?} run_digest={:02x?}",
                cta.ending_cumulative_cta_credit,
                &run.source_input_digest.0[..4],
                &run_digest.0[..4],
            )));
        }
        let expected_delta = sub(
            cta.ending_cumulative_cta_credit,
            cta.prior_cumulative_cta_credit,
            "cocycle delta CTA",
        )?;
        let decomposed_delta = add(
            add(
                cta.opening_net_assets_retranslation,
                cta.period_net_income_spread,
                "cocycle delta components",
            )?,
            cta.equity_and_dividend_spread,
            "cocycle delta components",
        )?;
        if cta.delta_cta_credit != expected_delta || cta.delta_cta_credit != decomposed_delta {
            return Err(invalid(format!(
                "cocycle CTA decomposition defect for member_id={member_hex}: expected_cta_mantissa={expected_delta} observed_cta_mantissa={} decomposed={decomposed_delta}",
                cta.delta_cta_credit,
            )));
        }
        members.push(CocycleMemberAudit {
            entity_id: tr.entity_id,
            expected_cta_mantissa: expected_cta,
            observed_cta_mantissa: cta.ending_cumulative_cta_credit,
            delta_cta_mantissa: cta.delta_cta_credit,
            line_count: st.lines.len(),
        });
    }
    Ok(CocycleAuditReport {
        run_digest,
        source_input_digest: run.source_input_digest,
        group_input_digest: run.group.input_digest,
        members,
    })
}

/// A translated computation and the audit of its exact run bytes. Native
/// reporting also consumes the pre-adjustment stock, including the synthetic
/// CTA leaf and retained/nominal Closing placement. That intermediate stays
/// private and is never serialized as part of the public run.
#[derive(Debug)]
pub struct TranslatedConsolidation {
    pub run: TranslatedMultiBookRun,
    pub audit: CocycleAuditReport,
    // Keep the exact digest preimage for authorized native exports.
    pub(super) plan_bytes: Vec<u8>,
    pub(super) reporting_members: Vec<BookMemberInput>,
}

struct IntercompanyPlacement<'a> {
    closing: closing::PreparedClosings<'a>,
    openings: Vec<OpeningIntercompanyContribution>,
    stock_attributions: Vec<IntercompanyStockAttribution>,
}

/// Translate each foreign member under its own plan, map charts, match
/// reciprocal pairs and check CTA conservation. A reporting-currency member
/// must have no translation plan. The source digest binds functional folds
/// and the nested group digest binds the translated reporting population.
/// Closing placement never enters period income. Group adjustments affect
/// ownership and NCI without changing the member's translation carry.
pub fn consolidate_multi_book_translated(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    options: TranslatedConsolidationOptions<'_>,
) -> Result<TranslatedConsolidation, ConcordatError> {
    let TranslatedConsolidationOptions {
        adjustments,
        closings,
    } = options;
    input.validate_sources()?;
    let derived = item_amounts(budget, input, plans, units)?;
    let plans = derived.as_deref().unwrap_or(plans);
    let mut placement = IntercompanyPlacement {
        closing: closing::prepare(input, closings)?,
        openings: Vec::new(),
        stock_attributions: Vec::new(),
    };
    require_currency(units, input.reporting_unit)?;
    if plans.len() > input.members.len() {
        return Err(invalid("more translation plans than group members"));
    }
    let mut by_entity = BTreeMap::new();
    let mut records = 0usize;
    for plan in plans {
        records = records
            .checked_add(plan.equity_layers.len())
            .and_then(|count| count.checked_add(plan.historical_rates.len()))
            .and_then(|count| count.checked_add(plan.intercompany_opening.len()))
            .and_then(|count| count.checked_add(plan.transaction_amounts.len()))
            .and_then(|count| count.checked_add(2))
            .ok_or_else(|| invalid("translation population exceeds bound"))?;
        if plan.equity_layers.len() > MAX_TRANSLATION_LAYERS
            || plan.historical_rates.len() > MAX_TRANSLATION_LAYERS
            || plan.intercompany_opening.len() > MAX_INTERCOMPANY_OPENINGS
            || plan.transaction_amounts.len() > MAX_INTERCOMPANY_OPENINGS
            || records > MAX_TRANSLATION_RECORDS
        {
            return Err(invalid("historical translation population exceeds bound"));
        }
        if plan.intercompany_opening.iter().any(|row| {
            row.pair_key.is_empty()
                || row.pair_key.trim() != row.pair_key
                || row.pair_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
                || row.pair_key.contains('\0')
        }) {
            return Err(invalid(
                "intercompany opening keys must be canonical and bounded",
            ));
        }
        if by_entity.insert(plan.entity_id, plan).is_some() {
            return Err(invalid("duplicate translation plan for a member"));
        }
    }
    let source_input_digest = match adjustments {
        Some(adjustments) => {
            // Check the combined population bound before traversing or cloning
            // caller adjustments. CTA remains entirely rate/source-derived.
            let digest = input.digest_with_adjustments(adjustments)?;
            let cta_accounts: BTreeSet<_> = plans.iter().map(|plan| plan.cta_account_id).collect();
            if adjustments.members.iter().any(|member| {
                member.stock.iter().chain(&member.income).any(|row| {
                    (row.debits != 0 || row.credits != 0) && cta_accounts.contains(&row.account_id)
                })
            }) {
                return Err(invalid(
                    "group adjustments cannot post to the source-derived CTA account",
                ));
            }
            digest
        }
        None => input.digest()?,
    };
    let source_input_digest = closing::bind_source(source_input_digest, closings)?;
    let plan_bytes = encode_plan(input, plans, units)?;
    let translation_plan_digest = Oid(domain_digest(TRANSLATION_PLAN_FORMAT, &[&plan_bytes]));
    let mut prepared = input.clone();
    // Normalize traversal before spending the caller's shared arithmetic
    // budget: an equivalent request must fail or finish at the same boundary.
    prepared
        .members
        .sort_by_key(|member| (member.snapshot.book_id, member.entity_id));
    let carried_pair_keys: BTreeSet<_> = plans
        .iter()
        .flat_map(|plan| &plan.intercompany_opening)
        .map(|opening| opening.pair_key.as_str())
        .collect();
    let mut translations = Vec::new();
    for member in &mut prepared.members {
        require_currency(units, member.functional_unit)?;
        let plan = by_entity.remove(&member.entity_id);
        if member.functional_unit == input.reporting_unit {
            if plan.is_some() {
                return Err(invalid(
                    "a reporting-currency member must not be translated",
                ));
            }
            for pair in &mut member.intercompany {
                if placement.closing.affected_keys.contains(&pair.pair_key) {
                    placement
                        .stock_attributions
                        .push(placement.closing.at_par_attribution(member.entity_id, pair));
                    pair.stock_net = 0;
                    continue;
                }
                if pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense
                    && carried_pair_keys.contains(pair.pair_key.as_str())
                {
                    let prior = sub(
                        pair.stock_net,
                        pair.income_net,
                        "at-par intercompany opening",
                    )?;
                    placement.openings.push(OpeningIntercompanyContribution {
                        entity_id: member.entity_id,
                        pair_key: pair.pair_key.clone(),
                        source_account_id: pair.account_id,
                        carrying_account_id: pair.account_id,
                        counterparty_entity: pair.counterparty_entity,
                        net: prior,
                    });
                    pair.stock_net = pair.income_net;
                }
            }
            continue;
        }
        let plan = plan.ok_or_else(|| {
            invalid(format!(
                "foreign member {} has no translation plan",
                member.entity_id.to_hex()
            ))
        })?;
        translations.push(translate_member(
            budget,
            input,
            member,
            plan,
            units,
            &mut placement,
        )?);
    }
    if !by_entity.is_empty() {
        return Err(invalid(
            "translation plan names an entity outside the group",
        ));
    }
    translations.sort_by_key(|result| result.entity_id);
    // Empty openings preserve the existing no-opening transcript. Keep both
    // endpoints whenever either has an amount, so an omitted/mismatched peer
    // cannot be silently dropped after rounding.
    let nonzero_openings: BTreeSet<_> = placement
        .openings
        .iter()
        .filter(|opening| opening.net != 0)
        .map(|opening| opening.pair_key.clone())
        .collect();
    placement
        .openings
        .retain(|opening| nonzero_openings.contains(&opening.pair_key));
    let group = consolidate_multi_book(
        &prepared,
        MultiBookConsolidationOptions {
            adjustments,
            openings: &placement.openings,
            stock_attributions: &placement.stock_attributions,
            acquisitions: &[],
        },
    )?;
    let run = TranslatedMultiBookRun {
        source_input_digest,
        translation_plan_digest,
        translations,
        group,
    };
    Ok(TranslatedConsolidation {
        audit: audit_translated_cocycle(&run)?,
        run,
        plan_bytes,
        reporting_members: prepared.members,
    })
}

fn translate_member(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    member: &mut BookMemberInput,
    plan: &CurrentRateMemberTranslation,
    units: &UnitRegistry,
    placement: &mut IntercompanyPlacement<'_>,
) -> Result<MemberTranslationResult, ConcordatError> {
    let local: BTreeMap<_, _> = member
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    let retained = local
        .get(&plan.retained_earnings_account_id)
        .filter(|account| account.is_leaf && account.account_type == 3)
        .ok_or_else(|| invalid("retained earnings must name a member-local equity leaf"))?;
    let retained_target = member
        .mapping
        .entries
        .iter()
        .find(|entry| entry.source_account_id == retained.id)
        .ok_or_else(|| invalid("retained earnings needs an explicit group mapping"))?
        .group_account_id;
    if input.ownership.iter().any(|owner| {
        owner.nci_equity_account_id == Some(retained_target)
            || owner
                .subsidiary_equity_account_ids
                .contains(&retained_target)
    }) {
        return Err(invalid(
            "retained earnings must be distinct from eliminated capital and NCI",
        ));
    }
    let cta = input
        .accounts
        .iter()
        .find(|account| account.id == plan.cta_account_id)
        .filter(|account| account.is_leaf && account.account_type == 3)
        .ok_or_else(|| invalid("CTA must name a group-chart equity leaf"))?;
    if retained_target == cta.id
        || member
            .mapping
            .entries
            .iter()
            .any(|entry| entry.group_account_id == cta.id)
        || input.ownership.iter().any(|owner| {
            owner.nci_equity_account_id == Some(cta.id)
                || owner.subsidiary_equity_account_ids.contains(&cta.id)
        })
    {
        return Err(invalid(
            "CTA must be distinct from mapped source equity, eliminated capital and NCI",
        ));
    }
    if plan.opening.source_digest == Oid([0; 32]) {
        return Err(invalid(
            "opening translation needs its retained source commitment",
        ));
    }
    let stock = nets(&member.stock)?;
    let stock_rows: BTreeMap<_, _> = member
        .stock
        .iter()
        .map(|row| (row.account_id, row))
        .collect();
    let income = nets(&member.income)?;
    if plan.income_close_state == IncomeCloseState::Unclosed
        && placement
            .closing
            .members
            .get(&member.entity_id)
            .is_some_and(|closing| closing.current_income_was_closed)
    {
        return Err(invalid(
            "mixed current-period foreign Closing requires complete income-account allocation; replay a fully closed or wholly unclosed current population",
        ));
    }
    let pair_openings = intercompany_openings(member, plan, &placement.closing)?;
    let functional = UnitId(member.functional_unit);
    let mut lines = Vec::new();
    let mut income_credit = 0;
    let mut stock_earnings_credit = 0;
    let mut dividend_debit = 0;
    let mut prior_dividend_debit = 0;
    let recorded = recorded_amounts(member, plan)?;
    let reporting = UnitId(input.reporting_unit);
    let mut pairs: Vec<_> = member.intercompany.iter().collect();
    pairs.sort_by(|a, b| a.pair_key.cmp(&b.pair_key));
    // A pair with an FX valuation part has one line on each source account:
    // the item's own account (`false`) and its valuation account (`true`).
    let mut pairs_by_account: BTreeMap<u128, Vec<_>> = BTreeMap::new();
    for pair in pairs {
        pairs_by_account
            .entry(pair.account_id)
            .or_default()
            .push((pair, false));
        if let Some(valuation) = &pair.valuation {
            pairs_by_account
                .entry(valuation.account_id)
                .or_default()
                .push((pair, true));
        }
    }
    for (&account_id, account) in &local {
        if !account.is_leaf {
            continue;
        }
        let stock_net = stock.get(&account_id).copied().unwrap_or(0);
        let income_net = income.get(&account_id).copied().unwrap_or(0);
        let (kind, source, flow) = match account.account_type {
            1 => (TranslationItemKind::Asset, stock_net, false),
            2 => (TranslationItemKind::Liability, stock_net, false),
            4 | 5 => {
                if plan.income_close_state == IncomeCloseState::Closed && stock_net != 0 {
                    return Err(invalid(format!(
                        "account {} has nonzero stock {stock_net} in a declared fully closed income population",
                        account.code
                    )));
                }
                stock_earnings_credit = sub(
                    stock_earnings_credit,
                    stock_net,
                    "functional stock earnings",
                )?;
                income_credit = sub(income_credit, income_net, "functional net income")?;
                (
                    if account.account_type == 4 {
                        TranslationItemKind::Revenue
                    } else {
                        TranslationItemKind::Expense
                    },
                    income_net,
                    true,
                )
            }
            3 => continue,
            _ if stock_net == 0 && income_net == 0 => continue,
            _ => {
                return Err(invalid(
                    "current-rate translation does not translate memo/statistical balances",
                ));
            }
        };
        let mut residual = source;
        for &(pair, valuation_part) in pairs_by_account.get(&account_id).into_iter().flatten() {
            let valuation_stock = pair.valuation.as_ref().map_or(0, |part| part.stock_net);
            let contribution = if valuation_part {
                valuation_stock
            } else if flow {
                pair.income_net
            } else {
                sub(pair.stock_net, valuation_stock, "pair item stock")?
            };
            // A recorded pair's own line takes the plan's amount; its valuation
            // line is converted like any other (`item_amounts`).
            let transaction_amount = match recorded.get(pair.pair_key.as_str()) {
                Some(row) if !valuation_part => recorded_line(
                    &pair.pair_key,
                    contribution,
                    if flow { row.income_net } else { row.stock_net },
                    reporting,
                    row.evidence,
                )?,
                _ => None,
            };
            if flow && !valuation_part {
                let closing = placement.closing.pair(member.entity_id, &pair.pair_key);
                if let Some(closing) = closing {
                    if closing.retained_account_id != retained.id
                        || closing.current_closed_net
                            != match plan.income_close_state {
                                IncomeCloseState::Closed => pair.income_net,
                                IncomeCloseState::Unclosed => 0,
                            }
                    {
                        return Err(invalid(
                            "Closing allocation differs from the member's retained account or current income closing state",
                        ));
                    }
                } else if plan.income_close_state == IncomeCloseState::Closed
                    && placement.closing.affected_keys.contains(&pair.pair_key)
                {
                    return Err(invalid(
                        "a closed income endpoint needs its own authenticated Closing allocation",
                    ));
                }
                let expected = match plan.income_close_state {
                    IncomeCloseState::Closed => 0,
                    IncomeCloseState::Unclosed => sub(
                        add(
                            pair_openings[&pair.pair_key].functional_net,
                            pair.income_net,
                            "intercompany functional opening plus income",
                        )?,
                        closing.map_or(0, |closing| closing.closed_net),
                        "remaining nominal intercompany contribution",
                    )?,
                };
                if pair.stock_net != expected {
                    return Err(invalid(format!(
                        "pair {} has stock/income scopes incompatible with the member's closing state",
                        pair.pair_key
                    )));
                }
            }
            append_line(
                &mut lines,
                account_id,
                kind,
                contribution,
                functional,
                flow,
                transaction_amount,
            )?;
            residual = sub(residual, contribution, "translation pair remainder")?;
        }
        append_line(
            &mut lines, account_id, kind, residual, functional, flow, None,
        )?;
    }
    let mut layers: Vec<_> = plan.equity_layers.iter().collect();
    layers.sort_by_key(|layer| {
        (
            layer.account_id,
            layer.historical_date,
            layer.dividend,
            layer.net,
            layer.activity_date,
        )
    });
    let mut layer_nets = BTreeMap::new();
    let mut layer_gross = BTreeMap::<u128, (i128, i128)>::new();
    let historical_dates: BTreeSet<_> = plan
        .historical_rates
        .iter()
        .map(|rate| rate.as_of)
        .collect();
    for layer in layers {
        if layer.account_id == retained.id
            || !local
                .get(&layer.account_id)
                .is_some_and(|account| account.is_leaf && account.account_type == 3)
            || layer.net == 0
            || layer.historical_date > input.effective_through
            || layer.activity_date > input.effective_through
        {
            return Err(invalid(
                "equity layers require nonzero amounts on distinct equity leaves with applicable historical and activity dates",
            ));
        }
        let net = layer_nets.entry(layer.account_id).or_insert(0);
        *net = add(*net, layer.net, "historical equity layers")?;
        append_balance(&mut layer_gross, layer.account_id, layer.net)?;
        if layer.dividend && layer.activity_date < input.effective_from {
            if !historical_dates.contains(&layer.historical_date) {
                return Err(invalid(
                    "prior dividend layers require their historical SpotClose Rate evidence",
                ));
            }
            prior_dividend_debit = add(
                prior_dividend_debit,
                layer.net,
                "functional prior dividends",
            )?;
            continue;
        }
        let kind = if layer.dividend {
            dividend_debit = add(dividend_debit, layer.net, "functional dividends")?;
            TranslationItemKind::Dividend {
                declaration_date: layer.historical_date,
            }
        } else {
            TranslationItemKind::ContributedEquity {
                originating_date: layer.historical_date,
            }
        };
        append_line(
            &mut lines,
            layer.account_id,
            kind,
            layer.net,
            functional,
            layer.activity_date >= input.effective_from,
            None,
        )?;
    }
    for (&account_id, account) in &local {
        if account.account_type != 3 || account_id == retained.id {
            continue;
        }
        if layer_nets.get(&account_id).copied().unwrap_or(0)
            != stock.get(&account_id).copied().unwrap_or(0)
        {
            return Err(invalid(format!(
                "historical equity layers do not cover stock account {}",
                account.code
            )));
        }
        let supplied = layer_gross.get(&account_id).copied().unwrap_or_default();
        let available = stock_rows.get(&account_id);
        if supplied.0 != available.map_or(0, |row| row.debits)
            || supplied.1 != available.map_or(0, |row| row.credits)
        {
            return Err(invalid(
                "historical equity layers must cover the member's complete gross stock population",
            ));
        }
    }
    let stock_retained_credit = sub(
        0,
        stock.get(&retained.id).copied().unwrap_or(0),
        "functional retained earnings sign",
    )?;
    let derived_opening_credit = sub(
        sub(
            add(
                stock_retained_credit,
                stock_earnings_credit,
                "functional earned equity",
            )?,
            income_credit,
            "functional opening earned equity",
        )?,
        prior_dividend_debit,
        "functional opening retained earnings after prior dividends",
    )?;
    if derived_opening_credit != plan.opening.retained_earnings_functional_credit {
        return Err(invalid(
            "retained earnings and prior unclosed income do not reconcile to the opening carry",
        ));
    }
    let statement = fa_registers::translate_current_rate(
        budget,
        &input.period,
        input.effective_through,
        functional,
        UnitId(input.reporting_unit),
        &lines,
        &plan.closing_rate,
        &plan.average_rate,
        &plan.historical_rates,
        plan.opening.retained_earnings_functional_credit,
        plan.opening.retained_earnings_reporting_credit,
        plan.opening.cumulative_cta_credit,
        units,
    )
    .map_err(|error| invalid(error.to_string()))?;
    let ending_retained_earnings_functional_credit = sub(
        add(
            plan.opening.retained_earnings_functional_credit,
            income_credit,
            "functional retained earnings roll-forward",
        )?,
        dividend_debit,
        "functional retained earnings after dividends",
    )?;
    // Convert each affected current contribution once. The same exact amount
    // supplies its stock location, its income elimination and its private carry.
    let mut affected: Vec<_> = member
        .intercompany
        .iter()
        .filter(|pair| {
            pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense
                && placement.closing.affected_keys.contains(&pair.pair_key)
        })
        .collect();
    affected.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    let mut attributed_current = BTreeMap::new();
    for pair in affected {
        let current = match recorded.get(pair.pair_key.as_str()) {
            Some(row) => row.income_net,
            None => convert_contribution(
                budget,
                pair.income_net,
                functional,
                UnitId(input.reporting_unit),
                &plan.average_rate,
                units,
            )?,
        };
        attributed_current.insert(pair.pair_key.clone(), current);
    }
    let mut reporting_stock = BTreeMap::new();
    let mut reporting_income = BTreeMap::new();
    for line in &statement.lines {
        let net = translated_net(line.reporting_amount, line.side)?;
        if matches!(
            line.kind,
            TranslationItemKind::Revenue | TranslationItemKind::Expense
        ) {
            append_balance(&mut reporting_income, line.account.0, net)?;
            if plan.income_close_state == IncomeCloseState::Closed {
                continue;
            }
        }
        append_balance(&mut reporting_stock, line.account.0, net)?;
    }
    let retained_reporting = if plan.income_close_state == IncomeCloseState::Closed {
        add(
            plan.opening.retained_earnings_reporting_credit,
            statement.translated_net_income_reporting,
            "closed reporting retained earnings",
        )?
    } else {
        plan.opening.retained_earnings_reporting_credit
    };
    let mut retained_residual = sub(0, retained_reporting, "reporting retained earnings sign")?;
    for pair in pair_openings.values() {
        let current_closed = if plan.income_close_state == IncomeCloseState::Closed {
            attributed_current.get(&pair.pair_key).copied().unwrap_or(0)
        } else {
            0
        };
        let carried = add(
            pair.reporting_net,
            current_closed,
            "closed reporting income attribution",
        )?;
        append_balance(&mut reporting_stock, retained.id, carried)?;
        retained_residual = sub(retained_residual, carried, "unattributed retained earnings")?;
        if !placement.closing.affected_keys.contains(&pair.pair_key) {
            placement.openings.push(OpeningIntercompanyContribution {
                entity_id: member.entity_id,
                pair_key: pair.pair_key.clone(),
                source_account_id: pair.account_id,
                carrying_account_id: retained.id,
                counterparty_entity: pair.counterparty_entity,
                net: pair.reporting_net,
            });
        }
    }
    append_balance(&mut reporting_stock, retained.id, retained_residual)?;
    let cta_digest = domain_digest(
        CTA_ACCOUNT_DOMAIN,
        &[
            &member.snapshot.book_id.0,
            &member.entity_id.0,
            &cta.id.to_be_bytes(),
        ],
    );
    let mut cta_id_bytes = [0; 16];
    cta_id_bytes.copy_from_slice(&cta_digest[..16]);
    let local_cta_id = u128::from_be_bytes(cta_id_bytes);
    if local.contains_key(&local_cta_id) {
        return Err(invalid(
            "derived CTA report account collides with the member chart",
        ));
    }
    append_balance(
        &mut reporting_stock,
        local_cta_id,
        sub(
            0,
            statement.cta_schedule.ending_cumulative_cta_credit,
            "CTA credit sign",
        )?,
    )?;
    member.accounts.push(Account {
        id: local_cta_id,
        code: format!("CTA-{local_cta_id:032x}"),
        name: "Cumulative translation adjustment (report only)".into(),
        account_type: 3,
        is_leaf: true,
    });
    member.mapping.entries.push(AccountMapping {
        source_account_id: local_cta_id,
        group_account_id: cta.id,
    });
    member.stock = balances(reporting_stock, input.reporting_unit);
    member
        .intercompany
        .sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    let mut intercompany_carry = Vec::new();
    for pair in &mut member.intercompany {
        let original_income = pair.income_net;
        if let Some(&current) = attributed_current.get(&pair.pair_key) {
            let opening = &pair_openings[&pair.pair_key];
            let (nominal_net, retained_net) = match plan.income_close_state {
                IncomeCloseState::Unclosed => (current, opening.reporting_net),
                IncomeCloseState::Closed => (
                    0,
                    add(
                        opening.reporting_net,
                        current,
                        "closed reporting pair stock",
                    )?,
                ),
            };
            placement
                .stock_attributions
                .push(IntercompanyStockAttribution {
                    entity_id: member.entity_id,
                    pair_key: pair.pair_key.clone(),
                    source_account_id: pair.account_id,
                    retained_account_id: Some(plan.retained_earnings_account_id),
                    counterparty_entity: pair.counterparty_entity,
                    nominal_net,
                    retained_net,
                });
            pair.stock_net = 0;
            pair.income_net = current;
        } else {
            let rate_doc = match pair.kind {
                fa_concordat::IntercompanyPairKind::ReciprocalReceivablePayable => {
                    &plan.closing_rate
                }
                fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense => &plan.average_rate,
            };
            let rate = rate_doc
                .to_rate(budget)
                .map_err(|error| invalid(error.to_string()))?;
            if pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense {
                pair.stock_net = if plan.income_close_state == IncomeCloseState::Closed {
                    0
                } else {
                    pair.income_net
                };
            }
            // Each source account's part is converted on its own, exactly as
            // its statement line is, so every part stays covered.
            let functional_valuation = pair
                .valuation
                .as_ref()
                .map_or((0, 0), |part| (part.stock_net, part.income_net));
            if let Some(valuation) = &mut pair.valuation {
                for net in [&mut valuation.stock_net, &mut valuation.income_net] {
                    let side = if *net >= 0 { Side::Debit } else { Side::Credit };
                    let amount = Amount::new(functional, magnitude(*net)?)
                        .convert(budget, reporting, &rate, rate_doc.rounding, units)
                        .map_err(|error| invalid(error.to_string()))?;
                    *net = translated_net(amount, side)?;
                }
            }
            let (valuation_stock, valuation_income) = pair
                .valuation
                .as_ref()
                .map_or((0, 0), |part| (part.stock_net, part.income_net));
            pair.stock_net = sub(pair.stock_net, functional_valuation.0, "pair item stock")?;
            pair.income_net = sub(pair.income_net, functional_valuation.1, "pair item income")?;
            match recorded.get(pair.pair_key.as_str()) {
                Some(row)
                    if pair.kind
                        == fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense =>
                {
                    pair.income_net = row.income_net;
                    pair.stock_net = if plan.income_close_state == IncomeCloseState::Closed {
                        0
                    } else {
                        row.income_net
                    };
                }
                Some(row) => {
                    pair.stock_net = row.stock_net;
                    pair.income_net = row.income_net;
                }
                None => {
                    for net in [&mut pair.stock_net, &mut pair.income_net] {
                        let side = if *net >= 0 { Side::Debit } else { Side::Credit };
                        let amount = Amount::new(functional, magnitude(*net)?)
                            .convert(budget, reporting, &rate, rate_doc.rounding, units)
                            .map_err(|error| invalid(error.to_string()))?;
                        *net = translated_net(amount, side)?;
                    }
                }
            }
            if pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalReceivablePayable {
                // Optional non-income rows preserve the declared period
                // contribution for exact cross-book matching. They do not
                // enter the income statement, and no balancing counterpart is
                // invented. Each part stays on its own source account.
                append_balance(&mut reporting_income, pair.account_id, pair.income_net)?;
                if let Some(valuation) = &pair.valuation {
                    append_balance(
                        &mut reporting_income,
                        valuation.account_id,
                        valuation.income_net,
                    )?;
                }
            }
            pair.stock_net = add(pair.stock_net, valuation_stock, "translated pair stock")?;
            pair.income_net = add(pair.income_net, valuation_income, "translated pair income")?;
        }
        if pair.kind == fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense {
            let opening = &pair_openings[&pair.pair_key];
            intercompany_carry.push(IntercompanyTranslationCarry {
                pair_key: pair.pair_key.clone(),
                account_id: pair.account_id,
                counterparty_entity: pair.counterparty_entity,
                functional_net: add(
                    opening.functional_net,
                    original_income,
                    "intercompany ending functional attribution",
                )?,
                reporting_net: add(
                    opening.reporting_net,
                    pair.income_net,
                    "intercompany ending reporting attribution",
                )?,
            });
        }
    }
    member.income = balances(reporting_income, input.reporting_unit);
    member.functional_unit = input.reporting_unit;
    Ok(MemberTranslationResult {
        entity_id: member.entity_id,
        ending_retained_earnings_functional_credit,
        intercompany_carry,
        statement,
    })
}

fn intercompany_openings(
    member: &BookMemberInput,
    plan: &CurrentRateMemberTranslation,
    closings: &closing::PreparedClosings<'_>,
) -> Result<BTreeMap<String, IntercompanyTranslationCarry>, ConcordatError> {
    let mut supplied = BTreeMap::new();
    for row in &plan.intercompany_opening {
        if supplied.insert(row.pair_key.as_str(), row).is_some() {
            return Err(invalid("duplicate intercompany opening attribution"));
        }
    }
    let mut result = BTreeMap::new();
    for pair in &member.intercompany {
        if pair.kind != fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense {
            continue;
        }
        let closing = closings.pair(member.entity_id, &pair.pair_key);
        if plan.income_close_state == IncomeCloseState::Closed
            && closing.is_none()
            && supplied.contains_key(pair.pair_key.as_str())
        {
            return Err(invalid(
                "carried income pairs need authenticated Closing attribution in a closed population",
            ));
        }
        let expected = if let Some(closing) = closing {
            sub(
                add(
                    pair.stock_net,
                    closing.closed_net,
                    "complete economic income contribution",
                )?,
                pair.income_net,
                "intercompany prior functional attribution before Closing",
            )?
        } else if plan.income_close_state == IncomeCloseState::Closed {
            0
        } else {
            sub(
                pair.stock_net,
                pair.income_net,
                "intercompany prior functional attribution",
            )?
        };
        let opening = match supplied.remove(pair.pair_key.as_str()) {
            Some(row) => {
                if row.account_id != pair.account_id
                    || row.counterparty_entity != pair.counterparty_entity
                    || row.functional_net != expected
                {
                    return Err(invalid(format!(
                        "opening pair {} changes its source identity or functional population",
                        pair.pair_key
                    )));
                }
                row.clone()
            }
            None if expected == 0 => IntercompanyTranslationCarry {
                pair_key: pair.pair_key.clone(),
                account_id: pair.account_id,
                counterparty_entity: pair.counterparty_entity,
                functional_net: 0,
                reporting_net: 0,
            },
            None => {
                return Err(invalid(format!(
                    "pair {} requires its retained prior-period translation attribution",
                    pair.pair_key
                )));
            }
        };
        result.insert(pair.pair_key.clone(), opening);
    }
    if !supplied.is_empty() {
        return Err(invalid(
            "opening attribution names an income pair outside the selected source",
        ));
    }
    Ok(result)
}

fn encode_plan(
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
) -> Result<Vec<u8>, ConcordatError> {
    let mut w = Writer::new();
    w.fixed(TRANSLATION_PLAN_FORMAT)
        .fixed(&FxLawId::TranslationCurrentRate.oid().0);
    let mut unit_ids = BTreeSet::from([input.reporting_unit]);
    unit_ids.extend(input.members.iter().map(|member| member.functional_unit));
    w.u32(u32::try_from(unit_ids.len()).map_err(|_| invalid("unit count exceeds format"))?);
    for id in unit_ids {
        require_currency(units, id)?;
        let unit = units
            .get(UnitId(id))
            .ok_or_else(|| invalid("unknown unit"))?;
        let UnitKind::Currency { iso4217 } = unit.kind else {
            return Err(invalid("non-currency unit"));
        };
        w.u32(id)
            .str(&unit.code)
            .u8(unit.scale)
            .u16(unit.version)
            .u16(iso4217)
            .u16(unit.rounding_default.id());
    }
    let mut plans: Vec<_> = plans.iter().collect();
    plans.sort_by_key(|plan| plan.entity_id);
    w.u32(u32::try_from(plans.len()).map_err(|_| invalid("plan count exceeds format"))?);
    for plan in &plans {
        w.fixed(&plan.entity_id.0)
            .u128(plan.retained_earnings_account_id)
            .u128(plan.cta_account_id)
            .u8(match plan.income_close_state {
                IncomeCloseState::Unclosed => 0,
                IncomeCloseState::Closed => 1,
            })
            .fixed(&plan.opening.source_digest.0)
            .i128(plan.opening.retained_earnings_functional_credit)
            .i128(plan.opening.retained_earnings_reporting_credit)
            .i128(plan.opening.cumulative_cta_credit);
        let mut layers: Vec<_> = plan.equity_layers.iter().collect();
        layers.sort_by_key(|layer| {
            (
                layer.account_id,
                layer.historical_date,
                layer.dividend,
                layer.net,
                layer.activity_date,
            )
        });
        w.list(&layers, |w, layer| {
            w.u128(layer.account_id)
                .i32(layer.historical_date.0)
                .i128(layer.net)
                .bool(layer.dividend);
        });
        w.bytes(
            &plan
                .closing_rate
                .canonical_bytes()
                .map_err(|error| invalid(error.to_string()))?,
        )
        .bytes(
            &plan
                .average_rate
                .canonical_bytes()
                .map_err(|error| invalid(error.to_string()))?,
        );
        let mut historical = plan
            .historical_rates
            .iter()
            .map(|rate| {
                rate.canonical_bytes()
                    .map_err(|error| invalid(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        historical.sort();
        w.list(&historical, |w, bytes| {
            w.bytes(bytes);
        });
    }
    let openings: Vec<_> = plans
        .iter()
        .filter(|plan| !plan.intercompany_opening.is_empty())
        .collect();
    if !openings.is_empty() {
        w.fixed(INTERCOMPANY_CARRY_FORMAT)
            .list(&openings, |w, plan| {
                w.fixed(&plan.entity_id.0);
                write_intercompany_carry(w, &plan.intercompany_opening);
            });
    }
    // Preserve existing plan bytes when historical and activity dates agree.
    // A separate movement date is an explicit new input, even when both dates
    // happen to lie in the same reporting period and totals remain unchanged.
    let movements: Vec<_> = plans
        .iter()
        .filter(|plan| {
            plan.equity_layers
                .iter()
                .any(|layer| layer.activity_date != layer.historical_date)
        })
        .collect();
    if !movements.is_empty() {
        w.fixed(EQUITY_MOVEMENT_FORMAT).list(&movements, |w, plan| {
            w.fixed(&plan.entity_id.0);
            let mut layers: Vec<_> = plan
                .equity_layers
                .iter()
                .filter(|layer| layer.activity_date != layer.historical_date)
                .collect();
            layers.sort_by_key(|layer| {
                (
                    layer.account_id,
                    layer.historical_date,
                    layer.dividend,
                    layer.net,
                    layer.activity_date,
                )
            });
            w.list(&layers, |w, layer| {
                w.u128(layer.account_id)
                    .i32(layer.historical_date.0)
                    .i128(layer.net)
                    .bool(layer.dividend)
                    .i32(layer.activity_date.0);
            });
        });
    }
    let recorded: Vec<_> = plans
        .iter()
        .filter(|plan| !plan.transaction_amounts.is_empty())
        .collect();
    if !recorded.is_empty() {
        w.fixed(TRANSACTION_AMOUNT_FORMAT)
            .list(&recorded, |w, plan| {
                w.fixed(&plan.entity_id.0);
                let mut rows: Vec<_> = plan.transaction_amounts.iter().collect();
                rows.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
                w.list(&rows, |w, row| {
                    w.str(&row.pair_key)
                        .u8(match row.kind {
                            fa_concordat::IntercompanyPairKind::ReciprocalReceivablePayable => 1,
                            fa_concordat::IntercompanyPairKind::ReciprocalRevenueExpense => 2,
                        })
                        .i128(row.stock_net)
                        .i128(row.income_net)
                        .fixed(&row.evidence);
                });
            });
    }
    w.finish().map_err(|error| invalid(error.to_string()))
}

pub(super) fn write_intercompany_carry(writer: &mut Writer, rows: &[IntercompanyTranslationCarry]) {
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    writer.list(&ordered, |writer, row| {
        writer
            .str(&row.pair_key)
            .u128(row.account_id)
            .fixed(&row.counterparty_entity.0)
            .i128(row.functional_net)
            .i128(row.reporting_net);
    });
}

impl MemberTranslationResult {
    // Shared encoding for the v1 translated run and the private native
    // reporting basis. Carries are a separate suffix in the v1 run.
    pub(super) fn write_statement(&self, w: &mut Writer) {
        w.fixed(&self.entity_id.0)
            .i128(self.ending_retained_earnings_functional_credit);
        let statement = &self.statement;
        w.str(&statement.period)
            .i32(statement.period_end.0)
            .u32(statement.functional_unit.0)
            .u32(statement.reporting_unit.0)
            .fixed(&statement.certificate_digest)
            .list(&statement.lines, |w, line| {
                let (tag, date) = match line.kind {
                    TranslationItemKind::Asset => (1, None),
                    TranslationItemKind::Liability => (2, None),
                    TranslationItemKind::ContributedEquity { originating_date } => {
                        (3, Some(originating_date))
                    }
                    TranslationItemKind::Revenue => (4, None),
                    TranslationItemKind::Expense => (5, None),
                    TranslationItemKind::Dividend { declaration_date } => {
                        (6, Some(declaration_date))
                    }
                };
                w.u128(line.account.0)
                    .u8(tag)
                    .opt(date.as_ref(), |w, date| {
                        w.i32(date.0);
                    })
                    .u8(if line.side == Side::Debit { 0 } else { 1 })
                    .u32(line.functional_amount.unit.0)
                    .i128(line.functional_amount.mantissa)
                    .u32(line.reporting_amount.unit.0)
                    .i128(line.reporting_amount.mantissa)
                    .fixed(&line.rate_doc_commit)
                    .u8(line.rate_purpose.tag());
            });
        for amount in [
            statement.total_assets_reporting,
            statement.total_liabilities_reporting,
            statement.total_contributed_equity_reporting,
            statement.total_revenue_reporting,
            statement.total_expense_reporting,
            statement.translated_net_income_reporting,
            statement.total_dividends_reporting,
            statement.prior_retained_earnings_reporting,
            statement.ending_retained_earnings_reporting,
            statement.cta_schedule.prior_cumulative_cta_credit,
            statement.cta_schedule.opening_net_assets_retranslation,
            statement.cta_schedule.period_net_income_spread,
            statement.cta_schedule.equity_and_dividend_spread,
            statement.cta_schedule.delta_cta_credit,
            statement.cta_schedule.ending_cumulative_cta_credit,
        ] {
            w.i128(amount);
        }
        // The same suffix the FX certificate hashes (`fa-zx30`): which lines
        // carry a counterparty's recorded amount. Absent when none does, so
        // earlier runs keep their bytes.
        let fixed: Vec<_> = statement
            .lines
            .iter()
            .enumerate()
            .filter_map(|(index, line)| line.transaction_evidence.map(|evidence| (index, evidence)))
            .collect();
        if !fixed.is_empty() {
            w.fixed(TRANSACTION_AMOUNT_DOMAIN)
                .list(&fixed, |w, (index, evidence)| {
                    w.u64(*index as u64).fixed(evidence);
                });
        }
    }
}

impl TranslatedMultiBookRun {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(TRANSLATED_MULTI_BOOK_FORMAT)
            .fixed(&self.source_input_digest.0)
            .fixed(&self.translation_plan_digest.0)
            .list(&self.translations, |w, result| result.write_statement(w));
        w.bytes(&self.group.canonical_bytes()?);
        let carries: Vec<_> = self
            .translations
            .iter()
            .filter(|result| !result.intercompany_carry.is_empty())
            .collect();
        if !carries.is_empty() {
            w.fixed(INTERCOMPANY_CARRY_FORMAT)
                .list(&carries, |w, result| {
                    w.fixed(&result.entity_id.0);
                    write_intercompany_carry(w, &result.intercompany_carry);
                });
        }
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            TRANSLATED_MULTI_BOOK_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }
}

/// Unified replay and Čech cocycle verifier for translated multi-book runs
/// (`fa-r8zg.2`). Recomputes every normalized amount, source binding, FX
/// schedule, ownership partition, and CTA decomposition before comparing the
/// complete result byte-for-byte.
pub fn verify_translated_multi_book_run(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    options: TranslatedConsolidationOptions<'_>,
    claimed: &TranslatedMultiBookRun,
) -> Result<CocycleAuditReport, ConcordatError> {
    let audit = audit_translated_cocycle(claimed)?;
    let replayed = consolidate_multi_book_translated(budget, input, plans, units, options)?.run;
    if replayed != *claimed {
        return Err(invalid(format!(
            "translated multi-book run differs from its replayed sources (expected input_digest={:02x?} observed={:02x?} run_digest={:02x?})",
            &replayed.source_input_digest.0[..4],
            &claimed.source_input_digest.0[..4],
            &audit.run_digest.0[..4],
        )));
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_concordat::OwnershipSpec;
    use fa_journal::{FxRateDocument, FxRatePurpose, FxRateTerms};
    use fa_money::RoundingLaw;
    use fa_money::rate::BudgetLimits;

    /// Acceptance test for `fa-r8zg.2`: unified translated multi-book
    /// consolidation, exact Čech cocycle / CTA balance-sheet closure audit, and
    /// planted negative controls (zero-net-effect perturbation, wrong historical
    /// rate OID, and CTA drift).
    #[test]
    fn translated_multi_book_consolidation_and_cocycle_verify() {
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap().0;
        let cad = units.lookup("CAD").unwrap().0;
        let acct = |id: u128, code: &str, kind: u8| Account {
            id,
            code: code.into(),
            name: code.into(),
            account_type: kind,
            is_leaf: true,
        };
        let bal = |account_id: u128, unit_id: u32, debits: i128, credits: i128| AccountBalance {
            account_id,
            unit_id,
            debits,
            credits,
        };
        let chart = vec![
            acct(1, "Cash", 1),
            acct(2, "Investment", 1),
            acct(3, "Liability", 2),
            acct(4, "Capital", 3),
            acct(5, "Retained", 3),
            acct(6, "CTA", 3),
            acct(7, "NCI", 3),
            acct(8, "Revenue", 4),
            acct(9, "Expense", 5),
            acct(10, "NCIIncome", 5),
        ];
        let map = ChartMapping {
            version: 1,
            entries: chart
                .iter()
                .map(|a| AccountMapping {
                    source_account_id: a.id,
                    group_account_id: a.id,
                })
                .collect(),
        };
        let parent = Id128([1; 16]);
        let sub = Id128([2; 16]);
        let d_open = DateDay::from_ymd(2026, 1, 1).unwrap();
        let d_end = DateDay::from_ymd(2026, 1, 31).unwrap();
        let make_rate =
            |num: u128, den: u128, at: DateDay, purpose: FxRatePurpose, source: &str| {
                FxRateDocument::new(
                    FxRateTerms {
                        base_unit: UnitId(usd),
                        quote_unit: UnitId(cad),
                        rate_num: num,
                        rate_den: den,
                        rounding: RoundingLaw::HalfEven,
                    },
                    at,
                    1,
                    purpose,
                    source,
                )
                .unwrap()
            };
        let closing_rate = make_rate(3, 4, d_end, FxRatePurpose::PeriodClose, "central-bank");
        let average_rate = make_rate(18, 25, d_end, FxRatePurpose::PeriodAverage, "central-bank");
        let hist_rate = make_rate(7, 10, d_open, FxRatePurpose::SpotClose, "central-bank");
        let sub_chart: Vec<Account> = chart.iter().filter(|a| a.id != 6).cloned().collect();
        let sub_map = ChartMapping {
            version: 1,
            entries: sub_chart
                .iter()
                .map(|a| AccountMapping {
                    source_account_id: a.id,
                    group_account_id: a.id,
                })
                .collect(),
        };
        let input = MultiBookConsolidationInput {
            consolidation_book_id: Id128([99; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            period: "FY2026-P01".into(),
            effective_from: d_open,
            effective_through: d_end,
            reporting_unit: usd,
            accounts: chart.clone(),
            members: vec![
                BookMemberInput {
                    entity_id: parent,
                    snapshot: BookSnapshot {
                        book_id: Id128([11; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 5,
                        period: "FY2026-P01".into(),
                        effective_from: d_open,
                        effective_through: d_end,
                        source_digest: Oid([11; 32]),
                    },
                    functional_unit: usd,
                    accounts: chart.clone(),
                    mapping: map,
                    stock: vec![
                        bal(1, usd, 3_000, 0),
                        bal(2, usd, 5_600, 0),
                        bal(4, usd, 0, 8_600),
                    ],
                    income: Vec::new(),
                    intercompany: Vec::new(),
                },
                BookMemberInput {
                    entity_id: sub,
                    snapshot: BookSnapshot {
                        book_id: Id128([12; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 6,
                        period: "FY2026-P01".into(),
                        effective_from: d_open,
                        effective_through: d_end,
                        source_digest: Oid([12; 32]),
                    },
                    functional_unit: cad,
                    accounts: sub_chart,
                    mapping: sub_map,
                    stock: vec![
                        bal(1, cad, 14_000, 0),
                        bal(3, cad, 0, 2_000),
                        bal(4, cad, 0, 10_000),
                        bal(8, cad, 0, 5_000),
                        bal(9, cad, 3_000, 0),
                    ],
                    income: vec![bal(8, cad, 0, 5_000), bal(9, cad, 3_000, 0)],
                    intercompany: Vec::new(),
                },
            ],
            ownership: vec![OwnershipSpec {
                parent_entity: parent,
                subsidiary_entity: sub,
                ownership_bps: 8_000,
                investment_account_id: 2,
                subsidiary_equity_account_ids: vec![4],
                nci_equity_account_id: Some(7),
                nci_income_account_id: Some(10),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
        };
        let plan = CurrentRateMemberTranslation {
            entity_id: sub,
            cta_account_id: 6,
            retained_earnings_account_id: 5,
            closing_rate,
            average_rate,
            historical_rates: vec![hist_rate],
            equity_layers: vec![EquityTranslationLayer {
                account_id: 4,
                historical_date: d_open,
                net: -10_000,
                dividend: false,
                activity_date: d_open,
            }],
            opening: TranslationOpening {
                source_digest: Oid([31; 32]),
                retained_earnings_functional_credit: 0,
                retained_earnings_reporting_credit: 0,
                cumulative_cta_credit: 0,
            },
            income_close_state: IncomeCloseState::Unclosed,
            intercompany_opening: Vec::new(),
            transaction_amounts: Vec::new(),
        };

        let cx = asupersync::Cx::detached_cancel_context();
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
        let opts = TranslatedConsolidationOptions::default();
        let computed = consolidate_multi_book_translated(
            &mut budget,
            &input,
            std::slice::from_ref(&plan),
            &units,
            opts,
        )
        .expect("translated multi-book consolidation must succeed");
        let run = computed.run;
        let audit = verify_translated_multi_book_run(
            &mut budget,
            &input,
            std::slice::from_ref(&plan),
            &units,
            opts,
            &run,
        )
        .expect("cocycle audit and full replay must verify");
        assert_eq!(audit, computed.audit);
        assert_eq!(audit.members.len(), 1);
        assert_eq!(
            audit.members[0].expected_cta_mantissa,
            audit.members[0].observed_cta_mantissa
        );
        assert_eq!(audit.members[0].observed_cta_mantissa, 560);

        // Negative control 1: zero-net-effect perturbation on subsidiary (shift
        // revenue +200 and expense +200 so net income and equity stay identical).
        let mut zero_net = input.clone();
        zero_net.members[1].stock[3].credits = 5_200;
        zero_net.members[1].stock[4].debits = 3_200;
        zero_net.members[1].income[0].credits = 5_200;
        zero_net.members[1].income[1].debits = 3_200;
        assert!(
            verify_translated_multi_book_run(
                &mut budget,
                &zero_net,
                std::slice::from_ref(&plan),
                &units,
                opts,
                &run,
            )
            .is_err(),
            "zero-net-effect perturbation must fail exact digest & replay verification"
        );

        // Negative control 2: wrong historical rate document OID (same numeric rate, different source commit).
        let mut wrong_rate = plan.clone();
        wrong_rate.historical_rates[0] =
            make_rate(7, 10, d_open, FxRatePurpose::SpotClose, "rogue-source");
        assert!(
            verify_translated_multi_book_run(
                &mut budget,
                &input,
                std::slice::from_ref(&wrong_rate),
                &units,
                opts,
                &run,
            )
            .is_err(),
            "substituted historical rate OID must be refused"
        );

        // Negative control 3: direct CTA cocycle tamper caught immediately by audit_translated_cocycle.
        let mut bad_cta = run.clone();
        bad_cta.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit = bad_cta.translations[0]
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit
            .saturating_add(1);
        let err = audit_translated_cocycle(&bad_cta)
            .expect_err("1-mantissa CTA defect must fail cocycle conservation");
        assert!(err.to_string().contains("expected_cta_mantissa="), "{err}");
    }
}
