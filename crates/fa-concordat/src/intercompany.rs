//! Intercompany pair matching and elimination derivation (`FA-INV-13`).

use std::collections::{BTreeMap, BTreeSet};

use fa_model::Id128;
use fa_statements::Account;

use crate::{
    ConcordatError, ConsolidationInput, EliminationEntry, EliminationLeg, EntityMemberInput,
    IntercompanyPairKind, IntercompanyPairSpec, MAX_IC_PAIRS, MatchedIntercompanyPair,
    OpeningIntercompanyPair, StockIntercompanyPair, checked_net, leaf_account,
};

pub(crate) fn stock_portions(
    pair: &StockIntercompanyPair,
) -> impl Iterator<Item = (Id128, u128, i128)> + '_ {
    pair.endpoints.iter().flat_map(|endpoint| {
        [
            Some((
                endpoint.entity_id,
                endpoint.source_account_id,
                endpoint.nominal_net,
            )),
            endpoint
                .retained_account_id
                .map(|account| (endpoint.entity_id, account, endpoint.retained_net)),
        ]
        .into_iter()
        .flatten()
    })
}

/// Match declared reciprocal intercompany pairs across member entities (`FA-INV-13`).
///
/// Every reciprocal pair must either net to zero (`entity_a_net + entity_b_net == 0`) or
/// carry an explicit difference leg on its declared `difference_account` within `max_fx_residual`.
/// Each entity/account endpoint must be exclusive to one pair, since matching consumes
/// its whole net in every requested unit rather than an individual transaction amount.
pub fn match_intercompany_pairs(
    members: &[EntityMemberInput],
    pairs: &[IntercompanyPairSpec],
    units: &[u32],
) -> Result<Vec<MatchedIntercompanyPair>, ConcordatError> {
    if pairs.len() > MAX_IC_PAIRS {
        return Err(ConcordatError::Input(
            "intercompany pairs exceed bound".into(),
        ));
    }
    let mut member_nets: BTreeMap<(Id128, u128, u32), i128> = BTreeMap::new();
    let mut known_entities = BTreeSet::new();
    for member in members {
        if !known_entities.insert(member.entity_id) {
            return Err(ConcordatError::Input(format!(
                "duplicate member entity {}",
                member.entity_id.to_hex()
            )));
        }
        for b in &member.balances {
            let net = checked_net(b.debits, b.credits)?;
            if member_nets
                .insert((member.entity_id, b.account_id, b.unit_id), net)
                .is_some()
            {
                return Err(ConcordatError::Input(format!(
                    "duplicate balance for entity {} account {:032x} unit {}",
                    member.entity_id.to_hex(),
                    b.account_id,
                    b.unit_id
                )));
            }
        }
    }

    let mut sorted_pairs: Vec<&IntercompanyPairSpec> = pairs.iter().collect();
    sorted_pairs.sort_by(|a, b| a.pair_code.cmp(&b.pair_code));
    for w in sorted_pairs.windows(2) {
        if w[0].pair_code == w[1].pair_code {
            return Err(ConcordatError::Input(format!(
                "duplicate intercompany pair code `{}`",
                w[0].pair_code
            )));
        }
    }

    // Validate ownership before matching amounts: an absent or currently zero
    // balance does not make an aggregate endpoint safe to assign twice.
    let mut endpoint_owners = BTreeMap::new();
    for spec in &sorted_pairs {
        if spec.pair_code.trim().is_empty() {
            return Err(ConcordatError::Input(
                "intercompany pair_code must be non-empty".into(),
            ));
        }
        if spec.entity_a == spec.entity_b {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` must connect two distinct entities",
                spec.pair_code
            )));
        }
        if !known_entities.contains(&spec.entity_a) || !known_entities.contains(&spec.entity_b) {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` references an entity outside the consolidation group",
                spec.pair_code
            )));
        }
        if spec.max_fx_residual < 0 {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` has negative max_fx_residual",
                spec.pair_code
            )));
        }
        let mut endpoints = [
            (spec.entity_a, spec.account_a),
            (spec.entity_b, spec.account_b),
        ];
        endpoints.sort_unstable();
        for (entity_id, account_id) in endpoints {
            if let Some(owner) =
                endpoint_owners.insert((entity_id, account_id), spec.pair_code.as_str())
            {
                return Err(ConcordatError::Input(format!(
                    "intercompany account {account_id:032x} for entity {} is assigned to both pair `{owner}` and `{}`; each entity/account endpoint may belong to only one aggregate pair",
                    entity_id.to_hex(),
                    spec.pair_code
                )));
            }
        }
    }

    let mut sorted_units = units.to_vec();
    sorted_units.sort_unstable();
    sorted_units.dedup();

    let mut matched = Vec::new();
    for spec in sorted_pairs {
        for &unit_id in &sorted_units {
            let a_net = member_nets
                .get(&(spec.entity_a, spec.account_a, unit_id))
                .copied()
                .unwrap_or(0);
            let b_net = member_nets
                .get(&(spec.entity_b, spec.account_b, unit_id))
                .copied()
                .unwrap_or(0);
            let raw_residual = a_net
                .checked_add(b_net)
                .ok_or(ConcordatError::Overflow("intercompany pair sum"))?;
            let difference_leg = if raw_residual == 0 {
                None
            } else {
                let Some(diff_acct) = spec.difference_account else {
                    return Err(ConcordatError::UnmatchedIntercompanyPair {
                        pair_code: spec.pair_code.clone(),
                        unit_id,
                        entity_a: spec.entity_a,
                        entity_b: spec.entity_b,
                        entity_a_net: a_net,
                        entity_b_net: b_net,
                        residual: raw_residual,
                    });
                };
                if raw_residual.unsigned_abs() > spec.max_fx_residual.unsigned_abs() {
                    return Err(ConcordatError::UnmatchedIntercompanyPair {
                        pair_code: spec.pair_code.clone(),
                        unit_id,
                        entity_a: spec.entity_a,
                        entity_b: spec.entity_b,
                        entity_a_net: a_net,
                        entity_b_net: b_net,
                        residual: raw_residual,
                    });
                }
                // To eliminate a_net and b_net cleanly, the difference leg takes `raw_residual`
                // (debit if raw_residual > 0, credit if raw_residual < 0).
                Some((diff_acct, raw_residual))
            };
            if a_net != 0 || b_net != 0 || difference_leg.is_some() {
                matched.push(MatchedIntercompanyPair {
                    pair_code: spec.pair_code.clone(),
                    kind: spec.kind,
                    unit_id,
                    entity_a: spec.entity_a,
                    account_a: spec.account_a,
                    entity_a_net: a_net,
                    entity_b: spec.entity_b,
                    account_b: spec.account_b,
                    entity_b_net: b_net,
                    difference_leg,
                });
            }
        }
    }
    Ok(matched)
}

pub(crate) fn push_reversing_leg(
    legs: &mut Vec<EliminationLeg>,
    entity_id: Id128,
    account_id: u128,
    unit_id: u32,
    net_to_eliminate: i128,
) -> Result<(), ConcordatError> {
    if net_to_eliminate > 0 {
        // Account has a net debit balance; credit it to eliminate.
        legs.push(EliminationLeg {
            entity_id,
            account_id,
            unit_id,
            debits: 0,
            credits: net_to_eliminate,
        });
    } else if net_to_eliminate < 0 {
        // Account has a net credit balance; debit it to eliminate.
        let debits = net_to_eliminate
            .checked_neg()
            .ok_or(ConcordatError::Overflow("reversing leg negation"))?;
        legs.push(EliminationLeg {
            entity_id,
            account_id,
            unit_id,
            debits,
            credits: 0,
        });
    }
    Ok(())
}

/// The balanced entry eliminating one matched declared pair.
pub(crate) fn pair_elimination(
    pair: &MatchedIntercompanyPair,
    accounts: &BTreeMap<u128, &Account>,
) -> Result<EliminationEntry, ConcordatError> {
    let mut legs = Vec::new();
    push_reversing_leg(
        &mut legs,
        pair.entity_a,
        pair.account_a,
        pair.unit_id,
        pair.entity_a_net,
    )?;
    push_reversing_leg(
        &mut legs,
        pair.entity_b,
        pair.account_b,
        pair.unit_id,
        pair.entity_b_net,
    )?;
    if let Some((diff_acct, diff_delta)) = pair.difference_leg {
        let account = accounts.get(&diff_acct).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` difference account {:032x} is unknown",
                pair.pair_code, diff_acct
            ))
        })?;
        if !account.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` difference account `{}` is a summary account",
                pair.pair_code, account.code
            )));
        }
        // The difference leg takes the residual: a debit when positive.
        let reversal = diff_delta.checked_neg().ok_or(ConcordatError::Overflow(
            "intercompany difference leg negation",
        ))?;
        push_reversing_leg(&mut legs, pair.entity_a, diff_acct, pair.unit_id, reversal)?;
    }
    let entry = EliminationEntry {
        code: format!("ELIM-IC-{}-U{}", pair.pair_code, pair.unit_id),
        description: format!(
            "Eliminate intercompany pair `{}` between {} and {}",
            pair.pair_code,
            pair.entity_a.to_hex(),
            pair.entity_b.to_hex()
        ),
        unit_id: pair.unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived intercompany elimination `{}` is not balanced",
            entry.code
        )));
    }
    Ok(entry)
}

/// The entry reversing every member's net on the group's shared-chart
/// intercompany accounts in `unit_id`, over the categories named (true:
/// balances, Asset and Liability; false: transactions, Revenue and Expense).
/// Each category must net to zero across the group: a charge one entity
/// books alone hits a due-from and a revenue account, which would otherwise
/// cancel each other.
pub(crate) fn group_elimination(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    group: &BTreeSet<u128>,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
    categories: &[bool],
) -> Result<Option<EliminationEntry>, ConcordatError> {
    let mut legs = Vec::new();
    for &balance_sheet in categories {
        let mut found = Vec::new();
        let mut residual = 0i128;
        for (&(entity, account_id, u), &net) in nets {
            if u != unit_id
                || net == 0
                || !group.contains(&account_id)
                || matches!(accounts[&account_id].account_type, 1 | 2) != balance_sheet
            {
                continue;
            }
            residual = residual
                .checked_add(net)
                .ok_or(ConcordatError::Overflow("intercompany group residual"))?;
            found.push((entity, account_id, net));
            push_reversing_leg(&mut legs, entity, account_id, unit_id, net)?;
        }
        if residual != 0 {
            return Err(ConcordatError::UnmatchedIntercompanyGroup {
                unit_id,
                residual,
                nets: found,
            });
        }
    }
    if legs.is_empty() {
        return Ok(None);
    }
    let entry = EliminationEntry {
        code: format!("ELIM-IC-GROUP-U{unit_id}"),
        description: format!(
            "Eliminate the group's intercompany balances and transactions in unit {unit_id}"
        ),
        unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived intercompany elimination `{}` is not balanced",
            entry.code
        )));
    }
    Ok(Some(entry))
}

/// Validate the selected amounts against the member population, retaining
/// exact endpoint identity without requiring exclusive aggregate accounts.
pub(crate) fn declared_pairs(
    members: &[EntityMemberInput],
    pairs: &[MatchedIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<MatchedIntercompanyPair>, ConcordatError> {
    let entities: BTreeSet<_> = members.iter().map(|member| member.entity_id).collect();
    if entities.len() != members.len() {
        return Err(ConcordatError::Input(
            "duplicate member entity in declared consolidation".into(),
        ));
    }
    let gross: BTreeMap<_, _> = members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
                )
            })
        })
        .collect();
    type DiffConsumedKey = ((Id128, Id128), u128, u32);
    let mut consumed: BTreeMap<(Id128, u128, u32), (i128, i128)> = BTreeMap::new();
    let mut diff_consumed: BTreeMap<DiffConsumedKey, (i128, i128)> = BTreeMap::new();
    let mut keys = BTreeSet::new();
    for pair in pairs {
        let Some(net_sum) = pair.entity_a_net.checked_add(pair.entity_b_net) else {
            return Err(ConcordatError::Overflow("declared pair sum"));
        };
        let difference_valid = match pair.difference_leg {
            None => net_sum == 0,
            Some((diff_acct, diff_delta)) => {
                diff_acct != pair.account_a
                    && diff_acct != pair.account_b
                    && diff_delta != 0
                    && diff_delta != i128::MIN
                    && net_sum == diff_delta
            }
        };
        if pair.pair_code.trim().is_empty()
            || pair.pair_code.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
            || !keys.insert(pair.pair_code.as_str())
            || pair.entity_a == pair.entity_b
            || pair.account_a == pair.account_b
            || !entities.contains(&pair.entity_a)
            || !entities.contains(&pair.entity_b)
            || !units.contains(&pair.unit_id)
            || !difference_valid
            || pair.entity_a_net == i128::MIN
            || pair.entity_b_net == i128::MIN
        {
            return Err(ConcordatError::Input(format!(
                "declared pair `{}` requires a unique bounded key, distinct group entities and accounts, a declared unit and exact opposite signed amounts or a matching difference leg",
                pair.pair_code
            )));
        }
        leaf_account(accounts, pair.account_a, "declared intercompany")?;
        leaf_account(accounts, pair.account_b, "declared intercompany")?;
        if let Some((diff_acct, diff_delta)) = pair.difference_leg {
            leaf_account(accounts, diff_acct, "declared intercompany difference")?;
            let pair_entities = if pair.entity_a <= pair.entity_b {
                (pair.entity_a, pair.entity_b)
            } else {
                (pair.entity_b, pair.entity_a)
            };
            // The journaled difference leg carries signed net `-diff_delta`:
            // positive diff_delta was absorbed by a credit on diff_acct; negative
            // diff_delta was absorbed by a debit on diff_acct.
            let diff_net = diff_delta.checked_neg().ok_or(ConcordatError::Overflow(
                "declared pair difference negation",
            ))?;
            let totals = diff_consumed
                .entry((pair_entities, diff_acct, pair.unit_id))
                .or_default();
            let slot = if diff_net >= 0 {
                &mut totals.0
            } else {
                &mut totals.1
            };
            *slot = slot
                .checked_add(diff_net.checked_abs().ok_or(ConcordatError::Overflow(
                    "declared pair difference magnitude",
                ))?)
                .ok_or(ConcordatError::Overflow("declared pair difference totals"))?;
        }
        let kinds = (
            accounts[&pair.account_a].account_type,
            accounts[&pair.account_b].account_type,
        );
        let category_matches = match pair.kind {
            IntercompanyPairKind::ReciprocalReceivablePayable => {
                matches!(kinds, (1, 2) | (2, 1))
            }
            IntercompanyPairKind::ReciprocalRevenueExpense => {
                matches!(kinds, (4, 5) | (5, 4))
            }
        };
        if !category_matches {
            return Err(ConcordatError::Input(format!(
                "declared pair `{}` requires reciprocal Asset/Liability or Revenue/Expense accounts matching its pair kind",
                pair.pair_code
            )));
        }
        for (entity, account_id, net) in [
            (pair.entity_a, pair.account_a, pair.entity_a_net),
            (pair.entity_b, pair.account_b, pair.entity_b_net),
        ] {
            let totals = consumed
                .entry((entity, account_id, pair.unit_id))
                .or_default();
            let slot = if net >= 0 {
                &mut totals.0
            } else {
                &mut totals.1
            };
            *slot = slot
                .checked_add(net.checked_abs().ok_or(ConcordatError::Overflow(
                    "declared pair contribution magnitude",
                ))?)
                .ok_or(ConcordatError::Overflow("declared pair contributions"))?;
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "declared pair contributions exceed the selected member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    for (((entity_a, entity_b), diff_acct, unit_id), (debits, credits)) in diff_consumed {
        let avail_a = gross
            .get(&(entity_a, diff_acct, unit_id))
            .copied()
            .unwrap_or_default();
        let avail_b = gross
            .get(&(entity_b, diff_acct, unit_id))
            .copied()
            .unwrap_or_default();
        let combined_debits = avail_a
            .0
            .checked_add(avail_b.0)
            .ok_or(ConcordatError::Overflow(
                "declared pair difference available debits",
            ))?;
        let combined_credits = avail_a
            .1
            .checked_add(avail_b.1)
            .ok_or(ConcordatError::Overflow(
                "declared pair difference available credits",
            ))?;
        if debits > combined_debits || credits > combined_credits {
            return Err(ConcordatError::Input(format!(
                "declared pair difference leg exceeds the selected member population for account {:032x} unit {}",
                diff_acct, unit_id
            )));
        }
    }
    let mut sorted: Vec<_> = pairs
        .iter()
        .filter(|pair| {
            pair.entity_a_net != 0 || pair.entity_b_net != 0 || pair.difference_leg.is_some()
        })
        .cloned()
        .collect();
    sorted.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    Ok(sorted)
}

pub(crate) fn residual_pair_nets(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    pairs: &[MatchedIntercompanyPair],
) -> Result<BTreeMap<(Id128, u128, u32), i128>, ConcordatError> {
    let mut residual = nets.clone();
    for pair in pairs {
        for (entity, account, net) in [
            (pair.entity_a, pair.account_a, pair.entity_a_net),
            (pair.entity_b, pair.account_b, pair.entity_b_net),
        ] {
            let slot = residual.entry((entity, account, pair.unit_id)).or_default();
            *slot = slot
                .checked_sub(net)
                .ok_or(ConcordatError::Overflow("declared pair residual"))?;
        }
    }
    Ok(residual)
}

pub(crate) fn declared_pair_elimination(
    pair: &MatchedIntercompanyPair,
    accounts: &BTreeMap<u128, &Account>,
) -> Result<EliminationEntry, ConcordatError> {
    let mut entry = pair_elimination(pair, accounts)?;
    // A caller's key "GROUP" must not collide with the residual group entry.
    entry.code = format!("ELIM-IC-DECLARED-{}-U{}", pair.pair_code, pair.unit_id);
    Ok(entry)
}

pub(crate) fn opening_pair_eliminations(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    openings: &[OpeningIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    if openings.is_empty() {
        return Ok(Vec::new());
    }
    let anchors: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
                )
            })
        })
        .collect();
    let mut reserved = BTreeSet::new();
    for owner in &input.ownership {
        reserved.insert(owner.investment_account_id);
        reserved.extend(owner.subsidiary_equity_account_ids.iter().copied());
        reserved.extend(owner.nci_equity_account_id);
        reserved.extend(owner.nci_income_account_id);
    }
    let mut consumed = BTreeMap::<(Id128, u128, u32), (i128, i128)>::new();
    let mut consume = |entity, account, unit, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account, unit)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(
                net.checked_abs()
                    .ok_or(ConcordatError::Overflow("opening intercompany magnitude"))?,
            )
            .ok_or(ConcordatError::Overflow("opening intercompany population"))?;
        Ok(())
    };
    for pair in stock_pairs {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    let mut seen = BTreeSet::new();
    let mut ordered: Vec<_> = openings.iter().collect();
    ordered.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    let mut entries = Vec::new();
    for pair in ordered {
        let anchor = anchors.get(pair.pair_code.as_str()).ok_or_else(|| {
            ConcordatError::Input(format!(
                "opening pair `{}` has no original income-pair endpoints",
                pair.pair_code
            ))
        })?;
        if !seen.insert(pair.pair_code.as_str())
            || !units.contains(&pair.unit_id)
            || anchor.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || anchor.unit_id != pair.unit_id
            || anchor.entity_a != pair.entity_a
            || anchor.entity_b != pair.entity_b
            || anchor.account_a != pair.source_account_a
            || anchor.account_b != pair.source_account_b
            || pair.entity_a_net.checked_add(pair.entity_b_net) != Some(0)
        {
            return Err(ConcordatError::Input(format!(
                "opening pair `{}` must retain its unique reciprocal income-pair identity and exact opposite amounts",
                pair.pair_code
            )));
        }
        let mut legs = Vec::new();
        for (entity, source, carrying, net) in [
            (
                pair.entity_a,
                pair.source_account_a,
                pair.account_a,
                pair.entity_a_net,
            ),
            (
                pair.entity_b,
                pair.source_account_b,
                pair.account_b,
                pair.entity_b_net,
            ),
        ] {
            leaf_account(accounts, carrying, "opening intercompany")?;
            if carrying != source
                && (accounts[&carrying].account_type != 3 || reserved.contains(&carrying))
            {
                return Err(ConcordatError::Input(format!(
                    "opening pair `{}` must retain its nominal account or a distinct earned-equity leaf outside capital and minority accounts",
                    pair.pair_code
                )));
            }
            consume(entity, carrying, pair.unit_id, net)?;
            push_reversing_leg(&mut legs, entity, carrying, pair.unit_id, net)?;
        }
        if pair.entity_a_net != 0 {
            let entry = EliminationEntry {
                code: format!("ELIM-IC-OPENING-{}-U{}", pair.pair_code, pair.unit_id),
                description: format!(
                    "Prior income from reciprocal pair {} (source accounts {:032x}/{:032x}) at its retained reporting-currency carrying amounts",
                    pair.pair_code, pair.source_account_a, pair.source_account_b
                ),
                unit_id: pair.unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(
                    "opening intercompany elimination does not balance".into(),
                ));
            }
            entries.push(entry);
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "opening and current intercompany contributions exceed the selected member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    Ok(entries)
}

pub(crate) fn stock_attribution_eliminations(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    openings: &[OpeningIntercompanyPair],
    attributions: &[StockIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    if attributions.is_empty() {
        return Ok(Vec::new());
    }
    let anchors: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    let opening_keys: BTreeSet<_> = openings
        .iter()
        .map(|pair| pair.pair_code.as_str())
        .collect();
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
                )
            })
        })
        .collect();
    let mut reserved = BTreeSet::new();
    for owner in &input.ownership {
        reserved.insert(owner.investment_account_id);
        reserved.extend(owner.subsidiary_equity_account_ids.iter().copied());
        reserved.extend(owner.nci_equity_account_id);
        reserved.extend(owner.nci_income_account_id);
    }
    let mut consumed = BTreeMap::<(Id128, u128, u32), (i128, i128)>::new();
    let mut consume = |entity, account, unit, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account, unit)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(net.checked_abs().ok_or(ConcordatError::Overflow(
                "attributed intercompany magnitude",
            ))?)
            .ok_or(ConcordatError::Overflow(
                "attributed intercompany population",
            ))?;
        Ok(())
    };
    // Check the complete joint population again after many-to-one mapping.
    // Separate validations could otherwise consume the same gross source twice.
    for pair in stock_pairs {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    for pair in openings {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    let mut ordered: Vec<_> = attributions.iter().collect();
    ordered.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for pair in ordered {
        let anchor = anchors.get(pair.pair_code.as_str()).ok_or_else(|| {
            ConcordatError::Input(format!(
                "attributed stock pair `{}` has no original income-pair endpoints",
                pair.pair_code
            ))
        })?;
        let [left, right] = &pair.endpoints;
        let left_total = left
            .nominal_net
            .checked_add(left.retained_net)
            .ok_or(ConcordatError::Overflow("left attributed stock total"))?;
        let right_total = right
            .nominal_net
            .checked_add(right.retained_net)
            .ok_or(ConcordatError::Overflow("right attributed stock total"))?;
        if !seen.insert(pair.pair_code.as_str())
            || opening_keys.contains(pair.pair_code.as_str())
            || !units.contains(&pair.unit_id)
            || anchor.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || anchor.unit_id != pair.unit_id
            || anchor.entity_a != left.entity_id
            || anchor.entity_b != right.entity_id
            || anchor.account_a != left.source_account_id
            || anchor.account_b != right.source_account_id
            || anchor.entity_a_net != 0
            || anchor.entity_b_net != 0
            || left_total.checked_add(right_total) != Some(0)
        {
            return Err(ConcordatError::Input(format!(
                "attributed stock pair `{}` requires disjoint opening keys, zero ordinary stock, the original reciprocal income endpoints and exactly opposite complete stock totals",
                pair.pair_code
            )));
        }
        for endpoint in &pair.endpoints {
            match endpoint.retained_account_id {
                Some(account) => {
                    leaf_account(accounts, account, "attributed intercompany retained")?;
                    if accounts[&account].account_type != 3 || reserved.contains(&account) {
                        return Err(ConcordatError::Input(format!(
                            "attributed stock pair `{}` needs an earned-equity leaf outside capital, investment and minority accounts",
                            pair.pair_code
                        )));
                    }
                }
                None if endpoint.retained_net != 0 => {
                    return Err(ConcordatError::Input(
                        "an attributed retained amount requires its carrying account".into(),
                    ));
                }
                None => {}
            }
        }
        let mut legs = Vec::new();
        for (entity, account, net) in stock_portions(pair) {
            consume(entity, account, pair.unit_id, net)?;
            push_reversing_leg(&mut legs, entity, account, pair.unit_id, net)?;
        }
        // A closed original and a later reversal can have zero economic total
        // but nonzero opposite portions. Both still require elimination.
        if !legs.is_empty() {
            let entry = EliminationEntry {
                code: format!("ELIM-IC-STOCK-{}-U{}", pair.pair_code, pair.unit_id),
                description: format!(
                    "Complete reciprocal income-pair stock {} at its nominal and retained carrying accounts",
                    pair.pair_code
                ),
                unit_id: pair.unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(
                    "attributed intercompany stock elimination does not balance".into(),
                ));
            }
            entries.push(entry);
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "ordinary, opening and attributed intercompany stock exceed the mapped member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    Ok(entries)
}
