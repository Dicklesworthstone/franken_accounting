//! Authenticated source Closing allocations, kept separate from report stock.
//!
//! These inputs do not grant authority or prove a journal computation. Native
//! adapters derive them by replaying retained YearEndClose sources and routes.
//! This layer checks their accounting identities and original gross coverage
//! before any translation or group adjustment can conceal missing sources.

use super::{
    BookMemberInput, ConcordatError, GroupAdjustments, Id128, IntercompanyStockAttribution,
    MemberIntercompanyContribution, MultiBookConsolidationInput, MultiBookConsolidationRun, Oid,
    Writer, add, consolidate_multi_book_with_adjustments,
    consolidate_multi_book_with_stock_attribution,
    consolidate_multi_book_with_stock_attribution_and_adjustments, domain_digest, invalid,
    magnitude,
};
use fa_statements::concordat::IntercompanyPairKind;
use std::collections::{BTreeMap, BTreeSet};

const CLOSING_INPUT_FORMAT: &[u8] = b"fa:multi-book-income-closing-source:v1";
const MAX_CLOSING_ATTRIBUTIONS: usize = 8192;

/// One selected economic income endpoint's authenticated transfer to retained
/// earnings. Nets are debit-positive in the member's functional currency.
/// The ordinary pair's stock is its actual remaining nominal balance; adding
/// `closed_net` recovers its complete economic root/reversal contribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyClosingAttribution {
    pub pair_key: String,
    pub source_account_id: u128,
    pub counterparty_entity: Id128,
    pub retained_account_id: u128,
    pub closed_net: i128,
    /// The part of the selected interval's income included in verified Closing.
    pub current_closed_net: i128,
}

/// Closing evidence for one member. The source commitment is the selected
/// member snapshot's source digest and must bind the
/// immutable close entries, their historical routes and their exact source
/// allocations. `current_income_was_closed` covers ALL economic income in the
/// member, including unrelated and offsetting gross activity, not just pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberIncomeClosing {
    pub entity_id: Id128,
    pub source_digest: Oid,
    pub current_income_was_closed: bool,
    pub pairs: Vec<IntercompanyClosingAttribution>,
}

pub(super) struct PreparedClosings<'a> {
    pub(super) members: BTreeMap<Id128, &'a MemberIncomeClosing>,
    pairs: BTreeMap<Id128, BTreeMap<&'a str, &'a IntercompanyClosingAttribution>>,
    pub(super) affected_keys: BTreeSet<String>,
}

impl PreparedClosings<'_> {
    pub(super) fn pair(
        &self,
        entity: Id128,
        pair_key: &str,
    ) -> Option<&IntercompanyClosingAttribution> {
        self.pairs
            .get(&entity)
            .and_then(|pairs| pairs.get(pair_key).copied())
    }

    pub(super) fn at_par_attribution(
        &self,
        entity: Id128,
        pair: &MemberIntercompanyContribution,
    ) -> IntercompanyStockAttribution {
        let closed = self.pair(entity, &pair.pair_key);
        IntercompanyStockAttribution {
            entity_id: entity,
            pair_key: pair.pair_key.clone(),
            source_account_id: pair.account_id,
            retained_account_id: closed.map(|row| row.retained_account_id),
            counterparty_entity: pair.counterparty_entity,
            nominal_net: pair.stock_net,
            retained_net: closed.map_or(0, |row| row.closed_net),
        }
    }
}

fn consume(
    consumed: &mut BTreeMap<(Id128, u128), (i128, i128)>,
    entity: Id128,
    account: u128,
    net: i128,
) -> Result<(), ConcordatError> {
    let row = consumed.entry((entity, account)).or_default();
    let column = if net >= 0 { &mut row.0 } else { &mut row.1 };
    *column = add(*column, magnitude(net)?, "original Closing source coverage")?;
    Ok(())
}

fn retained_leaf(
    input: &MultiBookConsolidationInput,
    member: &BookMemberInput,
    row: &IntercompanyClosingAttribution,
    reserved: &BTreeSet<u128>,
) -> Result<(), ConcordatError> {
    if row.retained_account_id == row.source_account_id
        || !member.accounts.iter().any(|account| {
            account.id == row.retained_account_id && account.is_leaf && account.account_type == 3
        })
    {
        return Err(invalid(
            "Closing attribution requires a distinct historical retained-equity leaf",
        ));
    }
    let mapped = member
        .mapping
        .entries
        .iter()
        .find(|mapping| mapping.source_account_id == row.retained_account_id)
        .ok_or_else(|| invalid("Closing retained earnings is not explicitly mapped"))?;
    if reserved.contains(&mapped.group_account_id)
        || !input.accounts.iter().any(|account| {
            account.id == mapped.group_account_id && account.is_leaf && account.account_type == 3
        })
    {
        return Err(invalid(
            "Closing attribution cannot use capital, investment or minority accounts as retained earnings",
        ));
    }
    Ok(())
}

/// Call only after the complete original input has passed validate_sources.
pub(super) fn prepare<'a>(
    input: &MultiBookConsolidationInput,
    closings: &'a [MemberIncomeClosing],
) -> Result<PreparedClosings<'a>, ConcordatError> {
    if closings.len() > input.members.len() {
        return Err(invalid("more Closing sources than member books"));
    }
    let mut prepared = PreparedClosings {
        members: BTreeMap::new(),
        pairs: BTreeMap::new(),
        affected_keys: BTreeSet::new(),
    };
    if closings.is_empty() {
        return Ok(prepared);
    }
    let mut reserved = BTreeSet::new();
    for owner in &input.ownership {
        reserved.insert(owner.investment_account_id);
        reserved.extend(owner.subsidiary_equity_account_ids.iter().copied());
        reserved.extend(owner.nci_equity_account_id);
        reserved.extend(owner.nci_income_account_id);
    }
    let mut consumed = BTreeMap::new();
    let mut gross = BTreeMap::new();
    for member in &input.members {
        for row in &member.stock {
            gross.insert(
                (member.entity_id, row.account_id),
                (row.debits, row.credits),
            );
        }
        for pair in &member.intercompany {
            consume(
                &mut consumed,
                member.entity_id,
                pair.account_id,
                pair.stock_net,
            )?;
        }
    }
    let mut records = 0usize;
    for closing in closings {
        records = records
            .checked_add(closing.pairs.len())
            .ok_or_else(|| invalid("Closing attribution population exceeds bound"))?;
        if records > MAX_CLOSING_ATTRIBUTIONS
            || closing.source_digest.0 == [0; 32]
            || prepared
                .members
                .insert(closing.entity_id, closing)
                .is_some()
        {
            return Err(invalid(
                "Closing sources require unique members, bounded pair populations and a source commitment",
            ));
        }
        let member = input
            .members
            .iter()
            .find(|member| member.entity_id == closing.entity_id)
            .ok_or_else(|| invalid("Closing source names an entity outside the group"))?;
        if closing.source_digest != member.snapshot.source_digest {
            return Err(invalid(
                "Closing attribution belongs to a different member source",
            ));
        }
        let mut pairs = BTreeMap::new();
        for row in &closing.pairs {
            if row.pair_key.is_empty()
                || row.pair_key.trim() != row.pair_key
                || row.pair_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
                || row.pair_key.contains('\0')
                || pairs.insert(row.pair_key.as_str(), row).is_some()
            {
                return Err(invalid(
                    "Closing pair identities must be unique and canonical",
                ));
            }
            let pair = member
                .intercompany
                .iter()
                .find(|pair| pair.pair_key == row.pair_key)
                .ok_or_else(|| invalid("Closing attribution has no selected economic pair"))?;
            if pair.kind != IntercompanyPairKind::ReciprocalRevenueExpense
                || pair.account_id != row.source_account_id
                || pair.counterparty_entity != row.counterparty_entity
                || (!closing.current_income_was_closed && row.current_closed_net != 0)
            {
                return Err(invalid(
                    "Closing attribution changes its income-pair identity or current closing classification",
                ));
            }
            magnitude(row.current_closed_net)?;
            add(
                pair.stock_net,
                row.closed_net,
                "complete economic income attribution",
            )?;
            retained_leaf(input, member, row, &reserved)?;
            consume(
                &mut consumed,
                member.entity_id,
                row.retained_account_id,
                row.closed_net,
            )?;
            prepared.affected_keys.insert(row.pair_key.clone());
        }
        prepared.pairs.insert(closing.entity_id, pairs);
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(invalid(
                "Closing and remaining nominal contributions exceed the original gross member stock",
            ));
        }
    }
    Ok(prepared)
}

pub(super) fn bind_source(
    original: Oid,
    closings: &[MemberIncomeClosing],
) -> Result<Oid, ConcordatError> {
    if closings.is_empty() {
        return Ok(original);
    }
    let mut ordered: Vec<_> = closings.iter().collect();
    ordered.sort_by_key(|closing| closing.entity_id);
    let mut writer = Writer::new();
    writer.fixed(&original.0).list(&ordered, |writer, closing| {
        writer
            .fixed(&closing.entity_id.0)
            .fixed(&closing.source_digest.0)
            .bool(closing.current_income_was_closed);
        let mut pairs: Vec<_> = closing.pairs.iter().collect();
        pairs.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
        writer.list(&pairs, |writer, row| {
            writer
                .str(&row.pair_key)
                .u128(row.source_account_id)
                .fixed(&row.counterparty_entity.0)
                .u128(row.retained_account_id)
                .i128(row.closed_net)
                .i128(row.current_closed_net);
        });
    });
    let bytes = writer
        .finish()
        .map_err(|error| invalid(error.to_string()))?;
    Ok(Oid(domain_digest(CLOSING_INPUT_FORMAT, &[&bytes])))
}

/// Consolidate reporting-currency members with verified Closing allocations.
/// Actual source stock, including its retained/nominal split, is left intact.
pub fn consolidate_multi_book_with_closing(
    input: &MultiBookConsolidationInput,
    closings: &[MemberIncomeClosing],
) -> Result<MultiBookConsolidationRun, ConcordatError> {
    consolidate_multi_book_with_closing_and_acquisitions(input, closings, None, &[])
}

pub fn consolidate_multi_book_with_closing_and_adjustments(
    input: &MultiBookConsolidationInput,
    closings: &[MemberIncomeClosing],
    adjustments: &GroupAdjustments,
) -> Result<MultiBookConsolidationRun, ConcordatError> {
    consolidate_multi_book_with_closing_and_acquisitions(input, closings, Some(adjustments), &[])
}

/// Apply evidenced acquisition differences to reporting-currency members.
/// Closing attribution and the group's top-side journal remain part of the run.
pub fn consolidate_multi_book_with_closing_and_acquisitions(
    input: &MultiBookConsolidationInput,
    closings: &[MemberIncomeClosing],
    adjustments: Option<&GroupAdjustments>,
    acquisitions: &[super::AcquisitionAllocation],
) -> Result<MultiBookConsolidationRun, ConcordatError> {
    use fa_statements::concordat::multi_book::consolidate_multi_book_with_acquisitions;
    input.validate_sources()?;
    let prepared = prepare(input, closings)?;
    if closings.is_empty() {
        if !acquisitions.is_empty() {
            return consolidate_multi_book_with_acquisitions(
                input,
                &[],
                &[],
                adjustments,
                acquisitions,
            );
        }
        return match adjustments {
            Some(adjustments) => consolidate_multi_book_with_adjustments(input, adjustments),
            None => super::consolidate_multi_book(input),
        };
    }
    let mut reporting = input.clone();
    let mut attributions = Vec::new();
    for member in &mut reporting.members {
        if member.functional_unit != input.reporting_unit {
            return Err(invalid(
                "foreign Closing sources require current-rate translation",
            ));
        }
        for pair in &mut member.intercompany {
            if prepared.affected_keys.contains(&pair.pair_key) {
                attributions.push(prepared.at_par_attribution(member.entity_id, pair));
                pair.stock_net = 0;
            }
        }
    }
    let mut run = match adjustments {
        _ if !acquisitions.is_empty() => consolidate_multi_book_with_acquisitions(
            &reporting,
            &[],
            &attributions,
            adjustments,
            acquisitions,
        )?,
        Some(adjustments) => consolidate_multi_book_with_stock_attribution_and_adjustments(
            &reporting,
            &[],
            &attributions,
            adjustments,
        )?,
        None => consolidate_multi_book_with_stock_attribution(&reporting, &[], &attributions)?,
    };
    run.input_digest = bind_source(run.input_digest, closings)?;
    Ok(run)
}

pub fn verify_multi_book_run_with_closing(
    input: &MultiBookConsolidationInput,
    closings: &[MemberIncomeClosing],
    claimed: &MultiBookConsolidationRun,
) -> Result<(), ConcordatError> {
    let replayed = consolidate_multi_book_with_closing(input, closings)?;
    if replayed != *claimed {
        return Err(invalid(
            "multi-book run differs from its replayed Closing sources",
        ));
    }
    Ok(())
}

pub fn verify_multi_book_run_with_closing_and_adjustments(
    input: &MultiBookConsolidationInput,
    closings: &[MemberIncomeClosing],
    adjustments: &GroupAdjustments,
    claimed: &MultiBookConsolidationRun,
) -> Result<(), ConcordatError> {
    let replayed =
        consolidate_multi_book_with_closing_and_adjustments(input, closings, adjustments)?;
    if replayed != *claimed {
        return Err(invalid(
            "multi-book run differs from its replayed Closing sources and adjustments",
        ));
    }
    Ok(())
}
