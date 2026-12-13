//! Ownership attribution and non-controlling interest (NCI) allocation.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::Id128;
use fa_model::limits::MAX_CONSOLIDATION_NCI_ATTRIBUTION_CELLS as MAX_NCI_ATTRIBUTION_CELLS;
use fa_statements::Account;

use crate::intercompany::push_reversing_leg;
use crate::{
    BPS_DENOMINATOR, ConcordatError, EliminationEntry, EliminationLeg, OwnershipSpec, leaf_account,
    round_bps_share,
};

pub(crate) fn entity_total_equity(
    member_nets: &BTreeMap<(Id128, u128, u32), i128>,
    accounts: &BTreeMap<u128, &Account>,
    entity_id: Id128,
    unit_id: u32,
) -> Result<i128, ConcordatError> {
    let mut total = 0i128;
    for (&(ent, acct_id, u), &net) in member_nets {
        if ent != entity_id || u != unit_id {
            continue;
        }
        // Equity (3), Revenue (4), Expense (5) all contribute to total equity (credit - debit = -net).
        if matches!(accounts[&acct_id].account_type, 3..=5) {
            let credit_contribution = net
                .checked_neg()
                .ok_or(ConcordatError::Overflow("entity equity contribution"))?;
            total = total
                .checked_add(credit_contribution)
                .ok_or(ConcordatError::Overflow("entity equity sum"))?;
        }
    }
    Ok(total)
}

/// Revenue (4) and Expense (5): an entity's earnings not yet closed to equity.
pub(crate) fn is_earnings(account: &Account) -> bool {
    matches!(account.account_type, 4 | 5)
}

/// Validate a single-parent ownership forest and order its links from the
/// deepest subsidiary upward. Emission remains in canonical parent/subsidiary
/// order; this order is only for exact attribution through intermediates.
pub(crate) fn ownership_attribution_order<'a>(
    sorted: &[&'a OwnershipSpec],
    known_entities: &BTreeSet<Id128>,
) -> Result<Vec<&'a OwnershipSpec>, ConcordatError> {
    let mut parents = BTreeMap::new();
    for &spec in sorted {
        if spec.parent_entity == spec.subsidiary_entity {
            return Err(ConcordatError::Input(
                "an entity cannot own itself in consolidation".into(),
            ));
        }
        if parents.insert(spec.subsidiary_entity, spec).is_some() {
            return Err(ConcordatError::Input(format!(
                "duplicate ownership specification for subsidiary {}",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if !known_entities.contains(&spec.parent_entity)
            || !known_entities.contains(&spec.subsidiary_entity)
        {
            return Err(ConcordatError::Input(
                "ownership specification references an entity outside members".into(),
            ));
        }
        if spec.ownership_bps == 0 || i128::from(spec.ownership_bps) > BPS_DENOMINATOR {
            return Err(ConcordatError::Input(format!(
                "ownership_bps {} must be in 1..=10000",
                spec.ownership_bps
            )));
        }
        if spec.subsidiary_equity_account_ids.is_empty() {
            return Err(ConcordatError::Input(
                "ownership specification requires at least one subsidiary equity account".into(),
            ));
        }
    }
    let mut depths = BTreeMap::new();
    for &subsidiary in parents.keys() {
        let mut seen = BTreeSet::new();
        let mut cursor = subsidiary;
        while let Some(spec) = parents.get(&cursor) {
            if !seen.insert(cursor) {
                return Err(ConcordatError::Input(format!(
                    "ownership cycle through entity {}",
                    cursor.to_hex()
                )));
            }
            cursor = spec.parent_entity;
        }
        depths.insert(subsidiary, seen.len());
    }
    let mut order = sorted.to_vec();
    order.sort_by(|a, b| {
        depths[&b.subsidiary_entity]
            .cmp(&depths[&a.subsidiary_entity])
            .then(a.parent_entity.cmp(&b.parent_entity))
            .then(a.subsidiary_entity.cmp(&b.subsidiary_entity))
    });
    Ok(order)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NciBucket {
    Earnings,
    Reserve(u128),
}

#[derive(Default)]
pub(crate) struct NciAttribution {
    pub(crate) earnings: BTreeMap<(Id128, u32), i128>,
    pub(crate) reserves: BTreeMap<(Id128, u32, u128), i128>,
}

/// Attribute post-acquisition equity from children to parents. Each link
/// splits the entity's own basis plus the controlling amounts already passed
/// up by its children. The minority is the exact residual of that link's
/// registered rounding; multiplying percentages first would change its law.
/// Capital is deliberately excluded: each parent's investment already funds
/// its direct share and is eliminated separately, exactly once.
pub(crate) fn attribute_nci(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    accounts: &BTreeMap<u128, &Account>,
    order: &[&OwnershipSpec],
    include_reserves: bool,
    remaining: &mut usize,
) -> Result<NciAttribution, ConcordatError> {
    let owners: BTreeMap<_, _> = order
        .iter()
        .map(|spec| (spec.subsidiary_entity, *spec))
        .collect();
    let mut basis: BTreeMap<Id128, BTreeMap<(u32, NciBucket), i128>> = BTreeMap::new();
    for (&(entity, account_id, unit), &net) in nets {
        let Some(spec) = owners.get(&entity) else {
            continue;
        };
        let account = accounts[&account_id];
        let bucket = if is_earnings(account) {
            NciBucket::Earnings
        } else if include_reserves
            && account.account_type == 3
            && !spec.subsidiary_equity_account_ids.contains(&account_id)
            && spec.nci_equity_account_id != Some(account_id)
        {
            NciBucket::Reserve(account_id)
        } else {
            continue;
        };
        let amount = basis
            .entry(entity)
            .or_default()
            .entry((unit, bucket))
            .or_default();
        *amount = net
            .checked_neg()
            .and_then(|credit| amount.checked_add(credit))
            .ok_or(ConcordatError::Overflow("ownership attribution basis"))?;
    }
    let mut attributed = NciAttribution::default();
    for spec in order {
        for ((unit, bucket), amount) in basis.remove(&spec.subsidiary_entity).unwrap_or_default() {
            *remaining = remaining.checked_sub(1).ok_or_else(|| {
                ConcordatError::Input(format!(
                    "max_consolidation_nci_attribution_cells ({MAX_NCI_ATTRIBUTION_CELLS}) exceeded; consolidate a smaller ownership forest or reserve-account scope"
                ))
            })?;
            let controlling = round_bps_share(amount, spec.ownership_bps, spec.rounding_law)?;
            let minority = amount
                .checked_sub(controlling)
                .ok_or(ConcordatError::Overflow("tiered noncontrolling share"))?;
            if minority != 0 {
                match bucket {
                    NciBucket::Earnings => {
                        attributed
                            .earnings
                            .insert((spec.subsidiary_entity, unit), minority);
                    }
                    NciBucket::Reserve(account) => {
                        attributed
                            .reserves
                            .insert((spec.subsidiary_entity, unit, account), minority);
                    }
                }
            }
            if controlling != 0 && owners.contains_key(&spec.parent_entity) {
                let parent = basis
                    .entry(spec.parent_entity)
                    .or_default()
                    .entry((unit, bucket))
                    .or_default();
                *parent = parent
                    .checked_add(controlling)
                    .ok_or(ConcordatError::Overflow("tiered controlling share"))?;
            }
        }
    }
    Ok(attributed)
}

/// The NCI's share of a partly owned subsidiary's `share` of `what`
/// (unclosed earnings, or a period's earnings), charged to the NCI income
/// allocation and credited to the NCI equity account (reversed for a share
/// of losses).
pub(crate) fn nci_allocation(
    spec: &OwnershipSpec,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
    share: i128,
    what: &str,
) -> Result<EliminationEntry, ConcordatError> {
    let sub = spec.subsidiary_entity.to_hex();
    let (Some(nci_acct), Some(income_acct)) =
        (spec.nci_equity_account_id, spec.nci_income_account_id)
    else {
        return Err(ConcordatError::Input(format!(
            "subsidiary {sub} has ownership {} bps (< 10000) and a non-zero NCI share {share} of its {what}, so nci_equity_account_id and nci_income_account_id are required",
            spec.ownership_bps
        )));
    };
    for id in [nci_acct, income_acct] {
        leaf_account(accounts, id, "NCI")?;
    }
    let magnitude = share
        .checked_abs()
        .ok_or(ConcordatError::Overflow("nci share magnitude"))?;
    let (charge, credit) = if share > 0 {
        ((income_acct, magnitude, 0), (nci_acct, 0, magnitude))
    } else {
        ((income_acct, 0, magnitude), (nci_acct, magnitude, 0))
    };
    let legs = [charge, credit]
        .into_iter()
        .map(|(account_id, debits, credits)| EliminationLeg {
            entity_id: spec.subsidiary_entity,
            account_id,
            unit_id,
            debits,
            credits,
        })
        .collect();
    Ok(EliminationEntry {
        code: format!("ELIM-NCI-{sub}-U{unit_id}"),
        description: format!(
            "Allocate the noncontrolling interest's share of subsidiary {sub}'s {what} ({} bps owned)",
            spec.ownership_bps
        ),
        unit_id,
        legs,
    })
}

/// The NCI's share of a partly owned subsidiary's reserves (Equity accounts
/// outside its eliminated capital and the NCI account: retained earnings
/// and other reserves), reclassified within equity. Each reserve is debited
/// with the NCI's share of it and the NCI credited with their sum, so no
/// prior period's earnings reach the income statement. `None` when every
/// share is zero; otherwise the entry and the NCI it recognizes.
pub(crate) fn nci_reserves_allocation(
    spec: &OwnershipSpec,
    shares: &BTreeMap<(Id128, u32, u128), i128>,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
) -> Result<Option<(EliminationEntry, i128)>, ConcordatError> {
    let mut legs = Vec::new();
    let mut total = 0i128;
    let first = (spec.subsidiary_entity, unit_id, 0);
    let last = (spec.subsidiary_entity, unit_id, u128::MAX);
    for (&(ent, _, acct_id), &share) in shares.range(first..=last) {
        // The reserve gives up the NCI's share: debit a credit reserve.
        push_reversing_leg(
            &mut legs,
            ent,
            acct_id,
            unit_id,
            share
                .checked_neg()
                .ok_or(ConcordatError::Overflow("nci reserve leg"))?,
        )?;
        total = total
            .checked_add(share)
            .ok_or(ConcordatError::Overflow("nci reserve total"))?;
    }
    if legs.is_empty() {
        return Ok(None);
    }
    let sub = spec.subsidiary_entity.to_hex();
    let Some(nci_acct) = spec.nci_equity_account_id else {
        return Err(ConcordatError::Input(format!(
            "subsidiary {sub} has ownership {} bps (< 10000) and reserves outside its capital, so nci_equity_account_id is required",
            spec.ownership_bps
        )));
    };
    leaf_account(accounts, nci_acct, "NCI")?;
    // Credit the NCI with the shares (a share of a deficit debits it).
    push_reversing_leg(&mut legs, spec.subsidiary_entity, nci_acct, unit_id, total)?;
    let entry = EliminationEntry {
        code: format!("ELIM-NCI-RES-{sub}-U{unit_id}"),
        description: format!(
            "Reclassify the noncontrolling interest's share of subsidiary {sub}'s reserves ({} bps owned)",
            spec.ownership_bps
        ),
        unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived NCI reserve reclassification `{}` is not balanced",
            entry.code
        )));
    }
    Ok(Some((entry, total)))
}
