//! Consolidation orchestration: member balance aggregation, intercompany
//! elimination assembly, investment/equity and NCI derivation, statement
//! evaluation, and consolidated equity conservation verification.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::limits::MAX_CONSOLIDATION_NCI_ATTRIBUTION_CELLS as MAX_NCI_ATTRIBUTION_CELLS;
use fa_model::{Id128, Oid};
use fa_statements::{
    Account, AccountBalance, ColumnInput, StatementDefinition, StatementInput, evaluate,
};

use crate::intercompany::{
    declared_pair_elimination, declared_pairs, group_elimination, match_intercompany_pairs,
    opening_pair_eliminations, pair_elimination, push_reversing_leg, residual_pair_nets,
    stock_attribution_eliminations, stock_portions,
};
use crate::nci::{
    attribute_nci, entity_total_equity, is_earnings, nci_allocation, nci_reserves_allocation,
    ownership_attribution_order,
};
use crate::{
    AcquisitionAllocationComponent, ConcordatError, ConsolidatedEquityReconciliation,
    ConsolidationInput, ConsolidationRun, EliminationEntry, EliminationLeg, EntityMemberInput,
    IntercompanyPairKind, IntercompanyPairSpec, MAX_ENTITIES, MAX_IC_PAIRS,
    MatchedIntercompanyPair, OpeningIntercompanyPair, OwnershipSpec, StockIntercompanyPair,
    checked_net, leaf_account, nets_of, round_bps_share,
};

type Totals = BTreeMap<(u128, u32), (i128, i128)>;

/// The members' balances plus every elimination leg, per `(account, unit)`.
pub(crate) fn totals_with(
    members: &[EntityMemberInput],
    eliminations: &[EliminationEntry],
) -> Result<Totals, ConcordatError> {
    let mut totals = Totals::new();
    let legs = eliminations
        .iter()
        .flat_map(|e| &e.legs)
        .map(|l| (l.account_id, l.unit_id, l.debits, l.credits));
    let balances = members
        .iter()
        .flat_map(|m| &m.balances)
        .map(|b| (b.account_id, b.unit_id, b.debits, b.credits));
    for (account_id, unit_id, debits, credits) in balances.chain(legs) {
        let slot = totals.entry((account_id, unit_id)).or_insert((0, 0));
        slot.0 = slot
            .0
            .checked_add(debits)
            .ok_or(ConcordatError::Overflow("consolidated debits"))?;
        slot.1 = slot
            .1
            .checked_add(credits)
            .ok_or(ConcordatError::Overflow("consolidated credits"))?;
    }
    Ok(totals)
}

/// Refuse an intercompany account that did not eliminate to zero.
fn eliminated_to_zero(
    totals: &Totals,
    accounts: impl IntoIterator<Item = (u128, u32)>,
) -> Result<(), ConcordatError> {
    for (account_id, unit_id) in accounts {
        let (d, c) = totals
            .get(&(account_id, unit_id))
            .copied()
            .unwrap_or((0, 0));
        if d != c {
            return Err(ConcordatError::Input(format!(
                "intercompany account {account_id:032x} did not eliminate to zero in unit {unit_id} ({d} != {c})"
            )));
        }
    }
    Ok(())
}

fn balances_of(totals: Totals) -> Vec<AccountBalance> {
    totals
        .into_iter()
        .map(
            |((account_id, unit_id), (debits, credits))| AccountBalance {
                account_id,
                unit_id,
                debits,
                credits,
            },
        )
        .collect()
}

/// Execute a deterministic consolidation run over member entity folds (`plan §12.3`, `FA-INV-13.core`).
///
/// Steps:
/// 1. Validates member inputs, accounts, units, and the ownership graph.
/// 2. Matches all declared `intercompany_pairs` (`match_intercompany_pairs`), refusing any
///    unmatched pair or FX residual outside the law's bound.
/// 3. Derives the balance sheet's balanced `EliminationEntry` records from the members' stock:
///    each matched intercompany pair; the group's shared-chart `intercompany_accounts` (balances
///    and transactions each netting to zero); and for each parent-subsidiary link, subsidiary
///    capital against the parent's investment account (one account may carry several
///    subsidiaries; the sum of controlling shares must equal its balance) with Non-Controlling
///    Interest on that capital, the NCI's share of the subsidiary's reserves reclassified within
///    equity, and its share of the subsidiary's unclosed earnings charged to the NCI income
///    allocation, each under the link's registered `RoundingLaw`. Post-acquisition equity
///    passes from leaves upward: an intermediate's basis includes only the controlling
///    amounts received from its children, never their capital or recognized minority.
/// 4. Derives the income statement's eliminations from the members' activity over its periods:
///    revenue/expense pairs, the group's revenue and expense accounts, and the NCI's share of
///    each partly owned subsidiary's earnings for the period.
/// 5. Evaluates the consolidated Balance Sheet (stock plus its eliminations) and Income
///    Statement (activity plus its eliminations) via `evaluate`, and proves consolidated equity
///    conservation (`FA-INV-13.core`).
pub fn consolidate(input: &ConsolidationInput) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_inner(input, None, &[], &[], &BTreeMap::new())
}

/// Consolidate immutable declared pair contributions rather than consuming
/// each endpoint's entire account balance. Several economic pairs may share
/// an endpoint; each key appears once in each selected population. The caller
/// folds original and reversal legs independently into cumulative `stock_pairs`
/// and period `income_pairs`, preserving later-period reversal activity.
///
/// The native profile admits exact reciprocal amounts without an inferred FX
/// difference. Role-selected group accounts consume only the residual after
/// these contributions, so a declared pair is never eliminated a second time.
/// Aggregate pair specifications belong to [`consolidate`] and cannot be mixed
/// into this profile. The unchanged output encoding is selected by the report
/// certificate's versioned computation contract.
pub fn consolidate_declared(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_declared_with_openings(input, stock_pairs, income_pairs, &[])
}

/// Preserve prior income attribution separately from the selected interval.
/// Opening eliminations affect stock only and do not change the member basis
/// used for minority attribution. They cannot introduce a new economic pair.
pub(crate) fn consolidate_declared_with_openings(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
    opening_pairs: &[OpeningIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_declared_with_stock_attribution(
        input,
        stock_pairs,
        income_pairs,
        opening_pairs,
        &[],
    )
}

/// Eliminate authenticated split stock without changing the original member
/// balances used for ownership and NCI. Opening and split-stock attribution
/// have disjoint pair keys; the ordinary income population remains unchanged.
pub(crate) fn consolidate_declared_with_stock_attribution(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
    opening_pairs: &[OpeningIntercompanyPair],
    stock_attributions: &[StockIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_declared_with_acquisitions(
        input,
        stock_pairs,
        income_pairs,
        opening_pairs,
        stock_attributions,
        &BTreeMap::new(),
    )
}

pub(crate) fn consolidate_declared_with_acquisitions(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
    opening_pairs: &[OpeningIntercompanyPair],
    stock_attributions: &[StockIntercompanyPair],
    acquisitions: &crate::multi_book::acquisition::Acquisitions<'_>,
) -> Result<ConsolidationRun, ConcordatError> {
    if !input.intercompany_pairs.is_empty() {
        return Err(ConcordatError::Input(
            "aggregate pair specifications cannot accompany declared pair contributions".into(),
        ));
    }
    if stock_pairs.len() > MAX_IC_PAIRS
        || income_pairs.len() > MAX_IC_PAIRS
        || opening_pairs.len() > MAX_IC_PAIRS
        || stock_attributions.len() > MAX_IC_PAIRS
    {
        return Err(ConcordatError::Input(
            "declared intercompany pairs exceed bound".into(),
        ));
    }
    if stock_pairs.is_empty()
        && income_pairs.is_empty()
        && opening_pairs.is_empty()
        && stock_attributions.is_empty()
    {
        return consolidate_inner(input, None, &[], &[], acquisitions);
    }
    let by_key: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    for pair in income_pairs {
        let same_endpoints = by_key.get(pair.pair_code.as_str()).is_some_and(|stock| {
            stock.kind == pair.kind
                && stock.unit_id == pair.unit_id
                && stock.entity_a == pair.entity_a
                && stock.account_a == pair.account_a
                && stock.entity_b == pair.entity_b
                && stock.account_b == pair.account_b
        });
        if !same_endpoints {
            return Err(ConcordatError::Input(format!(
                "income pair `{}` lacks the same immutable endpoints in cumulative stock",
                pair.pair_code
            )));
        }
        if pair.kind != IntercompanyPairKind::ReciprocalRevenueExpense {
            return Err(ConcordatError::Input(format!(
                "income pair `{}` is not a revenue/expense pair",
                pair.pair_code
            )));
        }
    }
    let income_keys: BTreeSet<_> = income_pairs
        .iter()
        .map(|pair| pair.pair_code.as_str())
        .collect();
    if stock_attributions
        .iter()
        .any(|pair| !income_keys.contains(pair.pair_code.as_str()))
    {
        return Err(ConcordatError::Input(
            "attributed stock requires the same pair in the current income population, including zero contributions".into(),
        ));
    }
    consolidate_inner(
        input,
        Some((stock_pairs, income_pairs)),
        opening_pairs,
        stock_attributions,
        acquisitions,
    )
}

type DeclaredPairInputs<'a> = (&'a [MatchedIntercompanyPair], &'a [MatchedIntercompanyPair]);

fn consolidate_inner(
    input: &ConsolidationInput,
    declared: Option<DeclaredPairInputs<'_>>,
    opening_pairs: &[OpeningIntercompanyPair],
    stock_attributions: &[StockIntercompanyPair],
    acquisitions: &crate::multi_book::acquisition::Acquisitions<'_>,
) -> Result<ConsolidationRun, ConcordatError> {
    if input.members.is_empty() || input.members.len() > MAX_ENTITIES {
        return Err(ConcordatError::Input(
            "consolidation requires 1..=1024 member entities".into(),
        ));
    }
    if input.units.is_empty() {
        return Err(ConcordatError::Input(
            "consolidation requires at least one unit".into(),
        ));
    }
    let mut units = input.units.clone();
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err(ConcordatError::Input(
            "duplicate unit in consolidation input".into(),
        ));
    }

    let accounts: BTreeMap<u128, &Account> = input.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != input.accounts.len() {
        return Err(ConcordatError::Input(
            "duplicate account in consolidation input".into(),
        ));
    }

    let mut pair_accounts = BTreeSet::new();
    for pair in &input.intercompany_pairs {
        let acct_a = accounts.get(&pair.account_a).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` account_a {:032x} is unknown",
                pair.pair_code, pair.account_a
            ))
        })?;
        if !acct_a.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account_a `{}` is a summary account",
                pair.pair_code, acct_a.code
            )));
        }
        let acct_b = accounts.get(&pair.account_b).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` account_b {:032x} is unknown",
                pair.pair_code, pair.account_b
            ))
        })?;
        if !acct_b.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account_b `{}` is a summary account",
                pair.pair_code, acct_b.code
            )));
        }
        let kind_ok = match pair.kind {
            IntercompanyPairKind::ReciprocalReceivablePayable => {
                matches!(acct_a.account_type, 1 | 2) && matches!(acct_b.account_type, 1 | 2)
            }
            IntercompanyPairKind::ReciprocalRevenueExpense => {
                matches!(acct_a.account_type, 4 | 5) && matches!(acct_b.account_type, 4 | 5)
            }
        };
        if !kind_ok {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account types (`{}` / `{}`) do not match {:?}",
                pair.pair_code, acct_a.code, acct_b.code, pair.kind
            )));
        }
        pair_accounts.insert(pair.account_a);
        pair_accounts.insert(pair.account_b);
        if let Some(diff_acct) = pair.difference_account {
            leaf_account(&accounts, diff_acct, "intercompany difference")?;
            if diff_acct == pair.account_a || diff_acct == pair.account_b {
                return Err(ConcordatError::Input(format!(
                    "intercompany pair `{}` difference account cannot equal account_a or account_b",
                    pair.pair_code
                )));
            }
            pair_accounts.insert(diff_acct);
        }
    }

    let member_nets = nets_of(&input.members, &accounts, &units, "the stock")?;
    let matched_pairs = match declared {
        Some((stock, _)) => declared_pairs(&input.members, stock, &accounts, &units)?,
        None => match_intercompany_pairs(&input.members, &input.intercompany_pairs, &units)?,
    };
    let known_entities: BTreeSet<Id128> = input.members.iter().map(|m| m.entity_id).collect();

    let group_accounts: BTreeSet<u128> = input.intercompany_accounts.iter().copied().collect();
    if group_accounts.len() != input.intercompany_accounts.len() {
        return Err(ConcordatError::Input(
            "duplicate intercompany account in consolidation input".into(),
        ));
    }
    for account_id in &group_accounts {
        let account = accounts.get(account_id).ok_or_else(|| {
            ConcordatError::Input(format!("intercompany account {account_id:032x} is unknown"))
        })?;
        if !account.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is a summary account",
                account.code
            )));
        }
        if !matches!(account.account_type, 1 | 2 | 4 | 5) {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is neither a balance-sheet (Asset, Liability) nor an income-statement (Revenue, Expense) account",
                account.code
            )));
        }
        if pair_accounts.contains(account_id) {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is both a group account and a declared pair's account",
                account.code
            )));
        }
    }

    // Validate the ownership graph upfront before running eliminations so
    // malformed account types or ownership/intercompany overlaps report
    // configuration errors rather than misleading elimination mismatches.
    let mut sorted_ownership: Vec<&OwnershipSpec> = input.ownership.iter().collect();
    sorted_ownership.sort_by(|a, b| {
        a.parent_entity
            .0
            .cmp(&b.parent_entity.0)
            .then(a.subsidiary_entity.0.cmp(&b.subsidiary_entity.0))
    });
    let attribution_order = ownership_attribution_order(&sorted_ownership, &known_entities)?;
    for spec in &sorted_ownership {
        leaf_account(&accounts, spec.investment_account_id, "investment")?;
        if accounts[&spec.investment_account_id].account_type != 1 {
            return Err(ConcordatError::Input(format!(
                "investment account `{}` must be an Asset account",
                accounts[&spec.investment_account_id].code
            )));
        }
        if group_accounts.contains(&spec.investment_account_id)
            || pair_accounts.contains(&spec.investment_account_id)
        {
            return Err(ConcordatError::Input(format!(
                "investment account `{}` cannot also be an intercompany account",
                accounts[&spec.investment_account_id].code
            )));
        }
        let mut seen_eq = BTreeSet::new();
        for &eq_acct in &spec.subsidiary_equity_account_ids {
            if !seen_eq.insert(eq_acct) {
                return Err(ConcordatError::Input(format!(
                    "duplicate subsidiary equity account {:032x} for subsidiary {}",
                    eq_acct,
                    spec.subsidiary_entity.to_hex()
                )));
            }
            leaf_account(&accounts, eq_acct, "subsidiary equity")?;
            if accounts[&eq_acct].account_type != 3 {
                return Err(ConcordatError::Input(format!(
                    "subsidiary equity account `{}` must be an Equity account",
                    accounts[&eq_acct].code
                )));
            }
            if group_accounts.contains(&eq_acct) || pair_accounts.contains(&eq_acct) {
                return Err(ConcordatError::Input(format!(
                    "subsidiary equity account `{}` cannot also be an intercompany account",
                    accounts[&eq_acct].code
                )));
            }
        }
        if let Some(nci_acct) = spec.nci_equity_account_id {
            leaf_account(&accounts, nci_acct, "NCI equity")?;
            if accounts[&nci_acct].account_type != 3 {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` must be an Equity account",
                    accounts[&nci_acct].code
                )));
            }
            if seen_eq.contains(&nci_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` cannot also be in subsidiary_equity_account_ids",
                    accounts[&nci_acct].code
                )));
            }
            if group_accounts.contains(&nci_acct) || pair_accounts.contains(&nci_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` cannot also be an intercompany account",
                    accounts[&nci_acct].code
                )));
            }
        }
        if let Some(income_acct) = spec.nci_income_account_id {
            leaf_account(&accounts, income_acct, "NCI income")?;
            if !is_earnings(accounts[&income_acct]) {
                return Err(ConcordatError::Input(format!(
                    "NCI income account `{}` must be a Revenue or Expense account",
                    accounts[&income_acct].code
                )));
            }
            if group_accounts.contains(&income_acct) || pair_accounts.contains(&income_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI income account `{}` cannot also be an intercompany account",
                    accounts[&income_acct].code
                )));
            }
        }
    }

    // The balance sheet's eliminations, from the members' stock.
    let mut eliminations = Vec::new();
    for pair in &matched_pairs {
        eliminations.push(if declared.is_some() {
            declared_pair_elimination(pair, &accounts)?
        } else {
            pair_elimination(pair, &accounts)?
        });
    }
    if let Some((stock, _)) = declared {
        eliminations.extend(opening_pair_eliminations(
            input,
            stock,
            opening_pairs,
            &accounts,
            &units,
        )?);
        eliminations.extend(stock_attribution_eliminations(
            input,
            stock,
            opening_pairs,
            stock_attributions,
            &accounts,
            &units,
        )?);
    }
    let group_residual = if declared.is_some() {
        let mut residual = residual_pair_nets(&member_nets, &matched_pairs)?;
        for pair in opening_pairs {
            for (entity, account, net) in [
                (pair.entity_a, pair.account_a, pair.entity_a_net),
                (pair.entity_b, pair.account_b, pair.entity_b_net),
            ] {
                let slot = residual.entry((entity, account, pair.unit_id)).or_default();
                *slot = slot
                    .checked_sub(net)
                    .ok_or(ConcordatError::Overflow("opening pair residual"))?;
            }
        }
        for pair in stock_attributions {
            for (entity, account, net) in stock_portions(pair) {
                let slot = residual.entry((entity, account, pair.unit_id)).or_default();
                *slot = slot
                    .checked_sub(net)
                    .ok_or(ConcordatError::Overflow("attributed stock pair residual"))?;
            }
        }
        Some(residual)
    } else {
        None
    };
    for &unit_id in &units {
        eliminations.extend(group_elimination(
            group_residual.as_ref().unwrap_or(&member_nets),
            &group_accounts,
            &accounts,
            unit_id,
            &[true, false],
        )?);
    }

    // Derive investment-vs-capital eliminations and the NCI's shares.
    // Validate acquisition allocations up front and remove any pre-acquisition
    // subsidiary equity adjustments from the post-acquisition NCI reserve basis.
    let mut nci_adjusted_nets: Option<BTreeMap<(Id128, u128, u32), i128>> = None;
    for spec in &sorted_ownership {
        let Some(alloc) = &spec.acquisition_allocation else {
            continue;
        };
        if !units.contains(&alloc.unit_id) {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} names unit {} outside the consolidation units",
                spec.subsidiary_entity.to_hex(),
                alloc.unit_id
            )));
        }
        if alloc.evidence_oid == Oid([0; 32]) {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} lacks a bound evidence document OID",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if alloc.consideration_mantissa <= 0 || alloc.historical_equity_mantissa <= 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} requires positive consideration and historical equity",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if alloc.goodwill_mantissa < 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} cannot carry negative goodwill ({})",
                spec.subsidiary_entity.to_hex(),
                alloc.goodwill_mantissa
            )));
        }
        if let Some(gw_acct) = alloc.goodwill_account_id {
            leaf_account(&accounts, gw_acct, "goodwill")?;
            let gw = accounts[&gw_acct];
            if gw.account_type != 1 {
                return Err(ConcordatError::Input(format!(
                    "goodwill account `{}` must be an Asset leaf account",
                    gw.code
                )));
            }
        } else if alloc.goodwill_mantissa > 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} has positive goodwill {} without goodwill_account_id",
                spec.subsidiary_entity.to_hex(),
                alloc.goodwill_mantissa
            )));
        }
        for comp in &alloc.components {
            if comp.mantissa <= 0 || !matches!(comp.side, 0 | 1) || comp.label.trim().is_empty() {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component for subsidiary {} requires side 0|1, positive mantissa, and non-empty label",
                    spec.subsidiary_entity.to_hex()
                )));
            }
            if comp.entity_id != spec.parent_entity && comp.entity_id != spec.subsidiary_entity {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component `{}` targets entity {} outside the parent/subsidiary link",
                    comp.label,
                    comp.entity_id.to_hex()
                )));
            }
            leaf_account(
                &accounts,
                comp.account_id,
                "acquisition allocation component",
            )?;
            let acct = accounts[&comp.account_id];
            if comp.account_id == spec.investment_account_id
                || spec
                    .subsidiary_equity_account_ids
                    .contains(&comp.account_id)
                || spec.nci_equity_account_id == Some(comp.account_id)
                || alloc.goodwill_account_id == Some(comp.account_id)
            {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component `{}` cannot overlap investment, contributed capital, NCI, or goodwill accounts",
                    comp.label
                )));
            }
            if spec.ownership_bps < 10_000
                && comp.entity_id == spec.subsidiary_entity
                && acct.account_type == 3
            {
                let adjusted = nci_adjusted_nets.get_or_insert_with(|| member_nets.clone());
                let delta = if comp.side == 0 {
                    comp.mantissa
                } else {
                    comp.mantissa.checked_neg().ok_or(ConcordatError::Overflow(
                        "acquisition component reserve adjustment",
                    ))?
                };
                let slot = adjusted
                    .entry((comp.entity_id, comp.account_id, alloc.unit_id))
                    .or_insert(0);
                *slot = slot.checked_add(delta).ok_or(ConcordatError::Overflow(
                    "acquisition component reserve sum",
                ))?;
            }
        }
    }
    let mut attribution_remaining = MAX_NCI_ATTRIBUTION_CELLS;
    let stock_attribution = attribute_nci(
        nci_adjusted_nets.as_ref().unwrap_or(&member_nets),
        &accounts,
        &attribution_order,
        true,
        &mut attribution_remaining,
    )?;
    let mut nci_recognized_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    let mut eliminated_sub_equity_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    // Equity impact (credit-normal) of the NCI allocations' debits: the
    // reserves they reclassify and the unclosed earnings they charge.
    let mut nci_allocated_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    // (parent, investment account, unit) -> (sum of controlling shares, subsidiaries):
    // one account may carry a parent's investments in several subsidiaries.
    let mut investment_expected: BTreeMap<(Id128, u128, u32), (i128, Vec<Id128>)> = BTreeMap::new();
    let mut recognize = |unit_id: u32, nci: i128, allocated: i128| -> Result<(), ConcordatError> {
        let total = nci_recognized_by_unit.entry(unit_id).or_insert(0);
        *total = total
            .checked_add(nci)
            .ok_or(ConcordatError::Overflow("nci total"))?;
        let impact = nci_allocated_by_unit.entry(unit_id).or_insert(0);
        *impact = impact
            .checked_sub(allocated)
            .ok_or(ConcordatError::Overflow("nci allocation total"))?;
        Ok(())
    };

    for spec in &sorted_ownership {
        for &unit_id in &units {
            let expected = investment_expected
                .entry((spec.parent_entity, spec.investment_account_id, unit_id))
                .or_insert((0, Vec::new()));
            expected.1.push(spec.subsidiary_entity);
            let mut sub_equity_credit = 0i128;
            let mut legs = Vec::new();
            for &eq_acct in &spec.subsidiary_equity_account_ids {
                let net = member_nets
                    .get(&(spec.subsidiary_entity, eq_acct, unit_id))
                    .copied()
                    .unwrap_or(0);
                // Equity is credit-normal: credit balance is `-net`.
                let credit_bal = net
                    .checked_neg()
                    .ok_or(ConcordatError::Overflow("subsidiary equity negation"))?;
                sub_equity_credit = sub_equity_credit
                    .checked_add(credit_bal)
                    .ok_or(ConcordatError::Overflow("subsidiary equity sum"))?;
                // Eliminate subsidiary equity account (debit if credit_bal > 0).
                push_reversing_leg(&mut legs, spec.subsidiary_entity, eq_acct, unit_id, net)?;
            }
            // The NCI also owns its share of the subsidiary's equity outside
            // its capital: its reserves, and its earnings not yet closed.
            let mut allocations = Vec::new();
            if spec.ownership_bps < 10_000 {
                if let Some((entry, share)) =
                    nci_reserves_allocation(spec, &stock_attribution.reserves, &accounts, unit_id)?
                {
                    allocations.push(entry);
                    recognize(unit_id, share, share)?;
                }
                let share = stock_attribution
                    .earnings
                    .get(&(spec.subsidiary_entity, unit_id))
                    .copied()
                    .unwrap_or(0);
                if share != 0 {
                    allocations.push(nci_allocation(
                        spec,
                        &accounts,
                        unit_id,
                        share,
                        "unclosed earnings",
                    )?);
                    recognize(unit_id, share, share)?;
                }
            }
            let active_alloc = spec
                .acquisition_allocation
                .as_ref()
                .filter(|alloc| alloc.unit_id == unit_id);
            if legs.is_empty() && active_alloc.is_none() {
                eliminations.extend(allocations);
                continue;
            }
            let controlling_share =
                round_bps_share(sub_equity_credit, spec.ownership_bps, spec.rounding_law)?;
            let nci_share = sub_equity_credit
                .checked_sub(controlling_share)
                .ok_or(ConcordatError::Overflow("nci share subtraction"))?;
            let mut extra_equity_impact = 0i128;
            let eliminated_investment = if let Some(alloc) = active_alloc {
                if sub_equity_credit != alloc.historical_equity_mantissa {
                    return Err(ConcordatError::Input(format!(
                        "acquisition allocation for subsidiary {} binds historical equity {}, but live contributed capital in unit {} is {}",
                        spec.subsidiary_entity.to_hex(),
                        alloc.historical_equity_mantissa,
                        unit_id,
                        sub_equity_credit
                    )));
                }
                let mut ordered_components: Vec<&AcquisitionAllocationComponent> =
                    alloc.components.iter().collect();
                ordered_components.sort_by(|a, b| {
                    a.entity_id
                        .cmp(&b.entity_id)
                        .then(a.account_id.cmp(&b.account_id))
                        .then(a.side.cmp(&b.side))
                        .then(a.label.cmp(&b.label))
                });
                let mut components_net_debit = 0i128;
                for comp in ordered_components {
                    let signed_debit = if comp.side == 0 {
                        legs.push(EliminationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id,
                            debits: comp.mantissa,
                            credits: 0,
                        });
                        comp.mantissa
                    } else {
                        legs.push(EliminationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id,
                            debits: 0,
                            credits: comp.mantissa,
                        });
                        comp.mantissa
                            .checked_neg()
                            .ok_or(ConcordatError::Overflow("acquisition component credit"))?
                    };
                    components_net_debit = components_net_debit
                        .checked_add(signed_debit)
                        .ok_or(ConcordatError::Overflow("acquisition components sum"))?;
                    if matches!(accounts[&comp.account_id].account_type, 3..=5) {
                        let credit_delta = signed_debit
                            .checked_neg()
                            .ok_or(ConcordatError::Overflow("acquisition equity delta"))?;
                        extra_equity_impact = extra_equity_impact
                            .checked_add(credit_delta)
                            .ok_or(ConcordatError::Overflow("acquisition equity sum"))?;
                    }
                }
                let excess = alloc
                    .consideration_mantissa
                    .checked_sub(controlling_share)
                    .ok_or(ConcordatError::Overflow("acquisition excess"))?;
                let allocated = components_net_debit
                    .checked_add(alloc.goodwill_mantissa)
                    .ok_or(ConcordatError::Overflow("acquisition allocated total"))?;
                if allocated != excess {
                    return Err(ConcordatError::Input(format!(
                        "acquisition allocation for subsidiary {} does not balance: consideration {} - controlling share {} = {}, but components net debit {} + goodwill {} = {}",
                        spec.subsidiary_entity.to_hex(),
                        alloc.consideration_mantissa,
                        controlling_share,
                        excess,
                        components_net_debit,
                        alloc.goodwill_mantissa,
                        allocated
                    )));
                }
                if alloc.goodwill_mantissa > 0 {
                    let gw_acct = alloc.goodwill_account_id.ok_or_else(|| {
                        ConcordatError::Input(
                            "positive goodwill requires goodwill_account_id".into(),
                        )
                    })?;
                    legs.push(EliminationLeg {
                        entity_id: spec.parent_entity,
                        account_id: gw_acct,
                        unit_id,
                        debits: alloc.goodwill_mantissa,
                        credits: 0,
                    });
                }
                alloc.consideration_mantissa
            } else {
                controlling_share
            };
            // Credit parent's investment account by `eliminated_investment`
            // (`controlling_share` for equal-capital, or `consideration_mantissa`
            // under an evidence-bound acquisition allocation); the parent's
            // investment balance is proved against the sum once every link is derived.
            let expected = investment_expected
                .get_mut(&(spec.parent_entity, spec.investment_account_id, unit_id))
                .ok_or(ConcordatError::Overflow("investment expectation"))?;
            expected.0 = expected
                .0
                .checked_add(eliminated_investment)
                .ok_or(ConcordatError::Overflow("expected controlling equity"))?;
            push_reversing_leg(
                &mut legs,
                spec.parent_entity,
                spec.investment_account_id,
                unit_id,
                eliminated_investment,
            )?;
            if nci_share != 0 {
                let nci_acct = spec.nci_equity_account_id.ok_or_else(|| {
                    ConcordatError::Input(format!(
                        "subsidiary {} has ownership {} bps (< 10000) and non-zero NCI {nci_share}, so nci_equity_account_id is required",
                        spec.subsidiary_entity.to_hex(),
                        spec.ownership_bps
                    ))
                })?;
                // Credit the NCI with its share of the capital.
                push_reversing_leg(
                    &mut legs,
                    spec.subsidiary_entity,
                    nci_acct,
                    unit_id,
                    nci_share,
                )?;
                recognize(unit_id, nci_share, 0)?;
            }
            let entry_elim = eliminated_sub_equity_by_unit.entry(unit_id).or_insert(0);
            *entry_elim = entry_elim
                .checked_sub(sub_equity_credit)
                .and_then(|v| v.checked_add(extra_equity_impact))
                .ok_or(ConcordatError::Overflow("eliminated sub equity total"))?;

            let entry = EliminationEntry {
                code: format!("ELIM-EQ-{}-U{}", spec.subsidiary_entity.to_hex(), unit_id),
                description: format!(
                    "Eliminate investment in subsidiary {} ({} bps) against subsidiary equity",
                    spec.subsidiary_entity.to_hex(),
                    spec.ownership_bps
                ),
                unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(format!(
                    "derived equity elimination `{}` is not balanced",
                    entry.code
                )));
            }
            eliminations.push(entry);
            eliminations.extend(allocations);
        }
    }
    for (&(parent_entity, investment_account_id, unit_id), (expected, subsidiaries)) in
        &investment_expected
    {
        let investment_balance = member_nets
            .get(&(parent_entity, investment_account_id, unit_id))
            .copied()
            .unwrap_or(0);
        if let Some(allocation) = acquisitions.get(&(parent_entity, investment_account_id)) {
            // Keep the original capital elimination and the native member
            // balances intact. Only a proven premium can clear the remainder.
            eliminations.push(allocation.elimination(unit_id, investment_balance, *expected)?);
        } else if investment_balance != *expected {
            return Err(ConcordatError::InvestmentEquityMismatch {
                parent_entity,
                investment_account_id,
                subsidiaries: subsidiaries.clone(),
                unit_id,
                investment_balance,
                expected_controlling_equity: *expected,
            });
        }
    }

    // Aggregate endpoints and role accounts net to zero. Individually
    // declared transactions may share ordinary accounts with external balances.
    let consolidated_totals = totals_with(&input.members, &eliminations)?;
    eliminated_to_zero(
        &consolidated_totals,
        matched_pairs
            .iter()
            .filter(|_| declared.is_none())
            .flat_map(|p| [(p.account_a, p.unit_id), (p.account_b, p.unit_id)])
            .chain(
                group_accounts
                    .iter()
                    .flat_map(|a| units.iter().map(move |u| (*a, *u))),
            ),
    )?;

    // The income statement's eliminations, from the members' activity.
    let income = &input.income;
    let income_nets = nets_of(&income.members, &accounts, &units, "the activity")?;
    let income_entities: BTreeSet<Id128> = income.members.iter().map(|m| m.entity_id).collect();
    if income_entities != known_entities || income.members.len() != input.members.len() {
        return Err(ConcordatError::Input(
            "the income statement's members must be the consolidation's members".into(),
        ));
    }
    if income.effective_from > input.effective_through || income.periods.is_empty() {
        return Err(ConcordatError::Input(
            "the income statement needs its periods and an effective_from no later than effective_through".into(),
        ));
    }
    let income_pairs: Vec<IntercompanyPairSpec> = input
        .intercompany_pairs
        .iter()
        .filter(|p| p.kind == IntercompanyPairKind::ReciprocalRevenueExpense)
        .cloned()
        .collect();
    let income_matched = match declared {
        Some((_, pairs)) => declared_pairs(&income.members, pairs, &accounts, &units)?,
        None => match_intercompany_pairs(&income.members, &income_pairs, &units)?,
    };
    let mut income_eliminations = Vec::new();
    for pair in &income_matched {
        income_eliminations.push(if declared.is_some() {
            declared_pair_elimination(pair, &accounts)?
        } else {
            pair_elimination(pair, &accounts)?
        });
    }
    let income_group_residual = if declared.is_some() {
        Some(residual_pair_nets(&income_nets, &income_matched)?)
    } else {
        None
    };
    for &unit_id in &units {
        income_eliminations.extend(group_elimination(
            income_group_residual.as_ref().unwrap_or(&income_nets),
            &group_accounts,
            &accounts,
            unit_id,
            &[false],
        )?);
    }
    let income_attribution = attribute_nci(
        &income_nets,
        &accounts,
        &attribution_order,
        false,
        &mut attribution_remaining,
    )?;
    for spec in &sorted_ownership {
        if spec.ownership_bps >= 10_000 {
            continue;
        }
        for &unit_id in &units {
            let share = income_attribution
                .earnings
                .get(&(spec.subsidiary_entity, unit_id))
                .copied()
                .unwrap_or(0);
            if share != 0 {
                income_eliminations.push(nci_allocation(
                    spec,
                    &accounts,
                    unit_id,
                    share,
                    "earnings for the period",
                )?);
            }
        }
    }
    let income_totals = totals_with(&income.members, &income_eliminations)?;
    eliminated_to_zero(
        &income_totals,
        income_matched
            .iter()
            .filter(|_| declared.is_none())
            .flat_map(|p| [(p.account_a, p.unit_id), (p.account_b, p.unit_id)])
            .chain(
                group_accounts
                    .iter()
                    .filter(|a| is_earnings(accounts[*a]))
                    .flat_map(|a| units.iter().map(move |u| (*a, *u))),
            ),
    )?;

    let bs_def = StatementDefinition::embedded("balance-sheet")?;
    let is_def = StatementDefinition::embedded("income-statement")?;
    let statement_input = |effective_from, periods: &[String], balances| StatementInput {
        book_id: input.consolidation_book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        accounts: input.accounts.clone(),
        units: units.clone(),
        columns: vec![ColumnInput {
            label: input.period.clone(),
            periods: periods.to_vec(),
            effective_from,
            effective_through: input.effective_through,
            balances,
        }],
    };
    let balance_sheet = evaluate(
        &bs_def,
        &statement_input(
            None,
            std::slice::from_ref(&input.period),
            balances_of(consolidated_totals),
        ),
    )?;
    let income_statement = evaluate(
        &is_def,
        &statement_input(
            Some(income.effective_from),
            &income.periods,
            balances_of(income_totals),
        ),
    )?;

    // Compute per-entity standalone total equity (Equity + Revenue - Expense, credit-normal)
    // and verify the FA-INV-13 consolidated equity conservation law per unit.
    let subsidiary_ids: BTreeSet<Id128> = sorted_ownership
        .iter()
        .map(|s| s.subsidiary_entity)
        .collect();

    // Net P&L / difference impact of intercompany eliminations per unit.
    let ic_equity_impact = |unit_id: u32| -> Result<i128, ConcordatError> {
        let mut total = 0i128;
        for elim in &eliminations {
            if elim.unit_id != unit_id || !elim.code.starts_with("ELIM-IC-") {
                continue;
            }
            for leg in &elim.legs {
                let acct_type = accounts[&leg.account_id].account_type;
                if matches!(acct_type, 3..=5) {
                    let net = checked_net(leg.debits, leg.credits)?;
                    let credit_contribution = net
                        .checked_neg()
                        .ok_or(ConcordatError::Overflow("ic equity impact"))?;
                    total = total
                        .checked_add(credit_contribution)
                        .ok_or(ConcordatError::Overflow("ic equity impact sum"))?;
                }
            }
        }
        Ok(total)
    };

    let mut equity_reconciliations = Vec::with_capacity(units.len());
    for &unit_id in &units {
        let mut parent_total_equity = 0i128;
        let mut subsidiaries_total_equity = 0i128;
        for member in &input.members {
            let eq = entity_total_equity(&member_nets, &accounts, member.entity_id, unit_id)?;
            if subsidiary_ids.contains(&member.entity_id) {
                subsidiaries_total_equity = subsidiaries_total_equity
                    .checked_add(eq)
                    .ok_or(ConcordatError::Overflow("subsidiaries_total_equity"))?;
            } else {
                parent_total_equity = parent_total_equity
                    .checked_add(eq)
                    .ok_or(ConcordatError::Overflow("parent_total_equity"))?;
            }
        }
        let nci_eq = nci_recognized_by_unit.get(&unit_id).copied().unwrap_or(0);
        let sub_eq_elim = eliminated_sub_equity_by_unit
            .get(&unit_id)
            .copied()
            .unwrap_or(0);
        let ic_eq_elim = ic_equity_impact(unit_id)?;
        let nci_alloc = nci_allocated_by_unit.get(&unit_id).copied().unwrap_or(0);
        let equity_eliminations = sub_eq_elim
            .checked_add(ic_eq_elim)
            .and_then(|v| v.checked_add(nci_alloc))
            .ok_or(ConcordatError::Overflow("equity_eliminations"))?;

        let expected_consolidated_equity = parent_total_equity
            .checked_add(subsidiaries_total_equity)
            .and_then(|v| v.checked_add(equity_eliminations))
            .and_then(|v| v.checked_add(nci_eq))
            .ok_or(ConcordatError::Overflow("expected_consolidated_equity"))?;

        let actual_consolidated_equity = balance_sheet
            .lines
            .iter()
            .find(|l| l.code == "total_equity" && l.unit_id == unit_id)
            .map(|l| l.amounts[0])
            .ok_or_else(|| {
                ConcordatError::Input("consolidated balance sheet missing total_equity line".into())
            })?;

        if expected_consolidated_equity != actual_consolidated_equity {
            return Err(ConcordatError::EquityReconciliationFailure {
                unit_id,
                expected_consolidated_equity,
                actual_consolidated_equity,
            });
        }

        let controlling_interest_equity = actual_consolidated_equity
            .checked_sub(nci_eq)
            .ok_or(ConcordatError::Overflow("controlling_interest_equity"))?;

        equity_reconciliations.push(ConsolidatedEquityReconciliation {
            unit_id,
            parent_total_equity,
            subsidiaries_total_equity,
            equity_eliminations,
            non_controlling_interest_equity: nci_eq,
            controlling_interest_equity,
            consolidated_total_equity: actual_consolidated_equity,
        });
    }

    Ok(ConsolidationRun {
        consolidation_book_id: input.consolidation_book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        period: input.period.clone(),
        matched_pairs,
        eliminations,
        income_eliminations,
        equity_reconciliations,
        balance_sheet,
        income_statement,
    })
}
