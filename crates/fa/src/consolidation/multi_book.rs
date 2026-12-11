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

use fa_journal::{FxLawId, FxRateDocument};
use fa_model::{EncodeError, Id128, Oid, Writer, domain_digest};
use fa_money::rate::ArithmeticBudget;
use fa_money::unit::UnitKind;
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_registers::{TranslatedStatement, TranslationInputLine, TranslationItemKind};
use fa_statements::concordat::ConcordatError;
use fa_statements::{Account, AccountBalance};
use fa_time::DateDay;
use fgdb_types::VId;

mod closing;

pub use closing::{
    IntercompanyClosingAttribution, MemberIncomeClosing, consolidate_multi_book_with_closing,
    consolidate_multi_book_with_closing_and_acquisitions,
    consolidate_multi_book_with_closing_and_adjustments, verify_multi_book_run_with_closing,
    verify_multi_book_run_with_closing_and_adjustments,
};

pub use fa_statements::concordat::multi_book::{
    AccountMapping, AcquisitionAllocation, AcquisitionComponent, BookMemberInput, BookSnapshot,
    ChartMapping, GroupAdjustmentMember, GroupAdjustments, IntercompanyStockAttribution,
    MemberBinding, MemberIntercompanyContribution, MultiBookConsolidationInput,
    MultiBookConsolidationRun, OpeningIntercompanyContribution, consolidate_multi_book,
    consolidate_multi_book_with_adjustments, consolidate_multi_book_with_openings,
    consolidate_multi_book_with_openings_and_adjustments,
    consolidate_multi_book_with_stock_attribution,
    consolidate_multi_book_with_stock_attribution_and_adjustments, verify_multi_book_run,
    verify_multi_book_run_with_adjustments,
};

pub const TRANSLATED_MULTI_BOOK_FORMAT: &[u8] = b"fa:translated-multi-book-consolidation:v1";
const TRANSLATION_PLAN_FORMAT: &[u8] = b"fa:multi-book-translation-plan:v1";
const CTA_ACCOUNT_DOMAIN: &[u8] = b"fa:multi-book-cta-report-account:v1";
const MAX_TRANSLATION_LAYERS: usize = 65_536;
const MAX_TRANSLATION_RECORDS: usize = 131_072;
const MAX_INTERCOMPANY_OPENINGS: usize = 4096;
const INTERCOMPANY_CARRY_FORMAT: &[u8] = b"fa:intercompany-translation-carry:v1";
const EQUITY_MOVEMENT_FORMAT: &[u8] = b"fa:equity-translation-movement-dates:v1";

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
) -> Result<(), ConcordatError> {
    if net != 0 {
        lines.push(TranslationInputLine {
            account: VId(account),
            kind,
            side: if net > 0 { Side::Debit } else { Side::Credit },
            functional_amount: Amount::new(functional_unit, magnitude(net)?),
            is_current_period_activity: current,
        });
    }
    Ok(())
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

fn require_currency(units: &UnitRegistry, id: u32) -> Result<(), ConcordatError> {
    match units.get(UnitId(id)) {
        Some(unit) if matches!(unit.kind, UnitKind::Currency { .. }) => Ok(()),
        _ => Err(invalid(format!("unit {id} is not a registered currency"))),
    }
}

/// Translate foreign members, map local charts, match exact reciprocal pairs,
/// and derive shared elimination/NCI/statement results. A plan is required for
/// every foreign member and forbidden for a reporting-currency member.
///
/// The input digest binds ORIGINAL functional-currency folds, while the nested
/// group digest binds their derived reporting-currency population. Replaying
/// requires the same source evidence, mappings, opening amounts and rate docs.
pub fn consolidate_multi_book_with_translation(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
) -> Result<TranslatedMultiBookRun, ConcordatError> {
    consolidate_translated_group(budget, input, plans, units, None, &[]).map(|(run, _)| run)
}

/// Translate the original member folds, then include independently admitted
/// group adjustments already denominated in reporting currency. Adjustments
/// affect ownership/NCI but never change member translation carry or CTA.
pub fn consolidate_multi_book_with_translation_and_adjustments(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    adjustments: &GroupAdjustments,
) -> Result<TranslatedMultiBookRun, ConcordatError> {
    consolidate_translated_group(budget, input, plans, units, Some(adjustments), &[])
        .map(|(run, _)| run)
}

/// Translate members while retaining authenticated Closing allocations on
/// their actual nominal/retained accounts. Closing never enters period income.
pub fn consolidate_multi_book_with_translation_and_closing(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    closings: &[MemberIncomeClosing],
) -> Result<TranslatedMultiBookRun, ConcordatError> {
    consolidate_translated_group(budget, input, plans, units, None, closings).map(|(run, _)| run)
}

pub fn consolidate_multi_book_with_translation_closing_and_adjustments(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    closings: &[MemberIncomeClosing],
    adjustments: &GroupAdjustments,
) -> Result<TranslatedMultiBookRun, ConcordatError> {
    consolidate_translated_group(budget, input, plans, units, Some(adjustments), closings)
        .map(|(run, _)| run)
}

struct IntercompanyPlacement<'a> {
    closing: closing::PreparedClosings<'a>,
    openings: Vec<OpeningIntercompanyContribution>,
    stock_attributions: Vec<IntercompanyStockAttribution>,
}

/// Return the actual post-translation, pre-adjustment source population as
/// well as the report. Native journals use this stock directly, including
/// its synthetic CTA leaf and the exact retained/nominal Closing placement.
pub(super) fn consolidate_translated_group(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    adjustments: Option<&GroupAdjustments>,
    closings: &[MemberIncomeClosing],
) -> Result<(TranslatedMultiBookRun, Vec<BookMemberInput>), ConcordatError> {
    input.validate_sources()?;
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
            .and_then(|count| count.checked_add(2))
            .ok_or_else(|| invalid("translation population exceeds bound"))?;
        if plan.equity_layers.len() > MAX_TRANSLATION_LAYERS
            || plan.historical_rates.len() > MAX_TRANSLATION_LAYERS
            || plan.intercompany_opening.len() > MAX_INTERCOMPANY_OPENINGS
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
    let translation_plan_digest = plan_digest(input, plans, units)?;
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
                if pair.kind
                    == fa_statements::concordat::IntercompanyPairKind::ReciprocalRevenueExpense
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
    let group = match adjustments {
        Some(adjustments) => consolidate_multi_book_with_stock_attribution_and_adjustments(
            &prepared,
            &placement.openings,
            &placement.stock_attributions,
            adjustments,
        )?,
        None => consolidate_multi_book_with_stock_attribution(
            &prepared,
            &placement.openings,
            &placement.stock_attributions,
        )?,
    };
    Ok((
        TranslatedMultiBookRun {
            source_input_digest,
            translation_plan_digest,
            translations,
            group,
        },
        prepared.members,
    ))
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
    let mut pairs: Vec<_> = member.intercompany.iter().collect();
    pairs.sort_by(|a, b| a.pair_key.cmp(&b.pair_key));
    let mut pairs_by_account: BTreeMap<u128, Vec<_>> = BTreeMap::new();
    for pair in pairs {
        pairs_by_account
            .entry(pair.account_id)
            .or_default()
            .push(pair);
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
        for pair in pairs_by_account.get(&account_id).into_iter().flatten() {
            let contribution = if flow {
                pair.income_net
            } else {
                pair.stock_net
            };
            if flow {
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
            append_line(&mut lines, account_id, kind, contribution, functional, flow)?;
            residual = sub(residual, contribution, "translation pair remainder")?;
        }
        append_line(&mut lines, account_id, kind, residual, functional, flow)?;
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
            pair.kind == fa_statements::concordat::IntercompanyPairKind::ReciprocalRevenueExpense
                && placement.closing.affected_keys.contains(&pair.pair_key)
        })
        .collect();
    affected.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    let mut attributed_current = BTreeMap::new();
    for pair in affected {
        attributed_current.insert(
            pair.pair_key.clone(),
            convert_contribution(
                budget,
                pair.income_net,
                functional,
                UnitId(input.reporting_unit),
                &plan.average_rate,
                units,
            )?,
        );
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
                fa_statements::concordat::IntercompanyPairKind::ReciprocalReceivablePayable => {
                    &plan.closing_rate
                }
                fa_statements::concordat::IntercompanyPairKind::ReciprocalRevenueExpense => {
                    &plan.average_rate
                }
            };
            let rate = rate_doc
                .to_rate(budget)
                .map_err(|error| invalid(error.to_string()))?;
            if pair.kind == fa_statements::concordat::IntercompanyPairKind::ReciprocalRevenueExpense
            {
                pair.stock_net = if plan.income_close_state == IncomeCloseState::Closed {
                    0
                } else {
                    pair.income_net
                };
            }
            for net in [&mut pair.stock_net, &mut pair.income_net] {
                let side = if *net >= 0 { Side::Debit } else { Side::Credit };
                let amount = Amount::new(functional, magnitude(*net)?)
                    .convert(
                        budget,
                        UnitId(input.reporting_unit),
                        &rate,
                        rate_doc.rounding,
                        units,
                    )
                    .map_err(|error| invalid(error.to_string()))?;
                *net = translated_net(amount, side)?;
            }
        }
        if pair.kind == fa_statements::concordat::IntercompanyPairKind::ReciprocalReceivablePayable
        {
            // Optional non-income rows preserve the declared period
            // contribution for exact cross-book matching. They do not enter
            // the income statement, and no balancing counterpart is invented.
            append_balance(&mut reporting_income, pair.account_id, pair.income_net)?;
        } else {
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
        if pair.kind != fa_statements::concordat::IntercompanyPairKind::ReciprocalRevenueExpense {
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

fn plan_digest(
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
) -> Result<Oid, ConcordatError> {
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
    let bytes = w.finish().map_err(|error| invalid(error.to_string()))?;
    Ok(Oid(domain_digest(TRANSLATION_PLAN_FORMAT, &[&bytes])))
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

/// Recompute every normalized amount, source binding and FX schedule before
/// comparing the complete result. A digest copied onto changed output fails.
pub fn verify_translated_multi_book_run(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    claimed: &TranslatedMultiBookRun,
) -> Result<(), ConcordatError> {
    let replayed = consolidate_multi_book_with_translation(budget, input, plans, units)?;
    if replayed != *claimed {
        return Err(invalid(
            "translated multi-book run differs from its replayed sources",
        ));
    }
    Ok(())
}

/// Replay translation and the independently bound group adjustment source.
pub fn verify_translated_multi_book_run_with_adjustments(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    adjustments: &GroupAdjustments,
    claimed: &TranslatedMultiBookRun,
) -> Result<(), ConcordatError> {
    let replayed = consolidate_multi_book_with_translation_and_adjustments(
        budget,
        input,
        plans,
        units,
        adjustments,
    )?;
    if replayed != *claimed {
        return Err(invalid(
            "translated run differs from its replayed group adjustments",
        ));
    }
    Ok(())
}

/// Replay retained Closing placement together with original member currencies,
/// historical rates and opaque predecessor amounts.
pub fn verify_translated_multi_book_run_with_closing(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    closings: &[MemberIncomeClosing],
    claimed: &TranslatedMultiBookRun,
) -> Result<(), ConcordatError> {
    let replayed =
        consolidate_multi_book_with_translation_and_closing(budget, input, plans, units, closings)?;
    if replayed != *claimed {
        return Err(invalid(
            "translated run differs from its replayed Closing sources",
        ));
    }
    Ok(())
}

pub fn verify_translated_multi_book_run_with_closing_and_adjustments(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    input: &MultiBookConsolidationInput,
    plans: &[CurrentRateMemberTranslation],
    units: &UnitRegistry,
    closings: &[MemberIncomeClosing],
    adjustments: &GroupAdjustments,
    claimed: &TranslatedMultiBookRun,
) -> Result<(), ConcordatError> {
    let replayed = consolidate_multi_book_with_translation_closing_and_adjustments(
        budget,
        input,
        plans,
        units,
        closings,
        adjustments,
    )?;
    if replayed != *claimed {
        return Err(invalid(
            "translated run differs from its replayed Closing sources and adjustments",
        ));
    }
    Ok(())
}
