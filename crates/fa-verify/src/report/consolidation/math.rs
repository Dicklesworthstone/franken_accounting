//! Exact consolidation arithmetic over independently folded entity balances.
//! The source is indexed once by unit and by (entity, unit); ownership and
//! intercompany calculations never scan unrelated units for every group link.

use super::{
    AcquisitionComponent, Balances, Chart, ConsolidationElimination, ConsolidationEquity,
    ConsolidationLeg, ConsolidationPair, Entity, Ownership, ReportError, Totals, add, entity_hex,
    invalid, negate, subtract,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Calculation {
    pub stock: Totals,
    pub activity: Totals,
    pub eliminations: Vec<ConsolidationElimination>,
    pub income_eliminations: Vec<ConsolidationElimination>,
    pub equity: Vec<ConsolidationEquity>,
}

struct Nets {
    cells: BTreeMap<(Entity, u128, u32), i128>,
    units: BTreeMap<u32, Vec<(Entity, u128, i128)>>,
    entities: BTreeMap<(Entity, u32), Vec<(u128, i128)>>,
}
impl Nets {
    fn new(source: &Balances) -> Result<Self, ReportError> {
        let mut cells = BTreeMap::new();
        for (&(entity, account, unit), &(debits, credits)) in source {
            if debits < 0 || credits < 0 {
                return Err(invalid("negative entity balance"));
            }
            let net = subtract(debits, credits)?;
            cells.insert((entity, account, unit), net);
        }
        Ok(Self::from_cells(cells))
    }
    fn from_cells(cells: BTreeMap<(Entity, u128, u32), i128>) -> Self {
        let mut out = Self {
            cells,
            units: BTreeMap::new(),
            entities: BTreeMap::new(),
        };
        for (&(entity, account, unit), &net) in &out.cells {
            out.units
                .entry(unit)
                .or_default()
                .push((entity, account, net));
            out.entities
                .entry((entity, unit))
                .or_default()
                .push((account, net));
        }
        out
    }
    fn without_pairs(&self, pairs: &[ConsolidationPair]) -> Result<Self, ReportError> {
        let mut cells = self.cells.clone();
        for pair in pairs {
            for (entity, account, net) in [
                (pair.entity_a, pair.account_a, pair.entity_a_net),
                (pair.entity_b, pair.account_b, pair.entity_b_net),
            ] {
                let cell = cells.entry((entity, account, pair.unit_id)).or_default();
                *cell = subtract(*cell, net)?;
            }
        }
        Ok(Self::from_cells(cells))
    }
    fn cell(&self, entity: Entity, account: u128, unit: u32) -> i128 {
        self.cells
            .get(&(entity, account, unit))
            .copied()
            .unwrap_or(0)
    }
    fn entity(&self, entity: Entity, unit: u32) -> &[(u128, i128)] {
        self.entities
            .get(&(entity, unit))
            .map_or(&[], Vec::as_slice)
    }
    fn credit(
        &self,
        schema: &impl Chart,
        entity: Entity,
        unit: u32,
        types: &[u8],
    ) -> Result<i128, ReportError> {
        self.entity(entity, unit)
            .iter()
            .try_fold(0, |sum, (account, net)| {
                if types.contains(&schema.account(*account)?.account_type) {
                    add(sum, negate(*net)?)
                } else {
                    Ok(sum)
                }
            })
    }
}

/// Compute signed HalfEven(amount * bps / 10000) without ever forming the
/// overflowing product. The quotient part is at most the original magnitude;
/// the remainder product is below 100 million. This also supports i128::MIN.
fn controlling_share(amount: i128, bps: u16) -> Result<i128, ReportError> {
    if !(1..=10_000).contains(&bps) {
        return Err(invalid("invalid ownership basis points"));
    }
    let magnitude = amount.unsigned_abs();
    let bps = u128::from(bps);
    let whole = (magnitude / 10_000)
        .checked_mul(bps)
        .ok_or_else(|| invalid("controlling share overflow"))?;
    let tail = (magnitude % 10_000) * bps;
    let mut rounded = whole
        .checked_add(tail / 10_000)
        .ok_or_else(|| invalid("controlling share overflow"))?;
    let remainder = tail % 10_000;
    if remainder > 5_000 || remainder == 5_000 && rounded % 2 != 0 {
        rounded = rounded
            .checked_add(1)
            .ok_or_else(|| invalid("controlling share overflow"))?;
    }
    if amount < 0 && rounded == i128::MIN.unsigned_abs() {
        return Ok(i128::MIN);
    }
    let rounded = i128::try_from(rounded).map_err(|_| invalid("controlling share overflow"))?;
    if amount < 0 {
        negate(rounded)
    } else {
        Ok(rounded)
    }
}

#[cfg(test)]
fn minority_share(amount: i128, bps: u16) -> Result<i128, ReportError> {
    subtract(amount, controlling_share(amount, bps)?)
}

/// Reverse a signed debit-normal net; zero has no monetary leg.
pub(super) fn reversing(
    legs: &mut Vec<ConsolidationLeg>,
    entity: Entity,
    account: u128,
    unit: u32,
    net: i128,
) -> Result<(), ReportError> {
    if net == 0 {
        return Ok(());
    }
    let (debits, credits) = if net > 0 { (0, net) } else { (negate(net)?, 0) };
    legs.push(ConsolidationLeg {
        entity_id: entity,
        account_id: account,
        unit_id: unit,
        debits,
        credits,
    });
    Ok(())
}

pub(super) fn balanced(
    entry: ConsolidationElimination,
) -> Result<ConsolidationElimination, ReportError> {
    let (mut debits, mut credits) = (0, 0);
    for leg in &entry.legs {
        if leg.unit_id != entry.unit_id
            || leg.debits < 0
            || leg.credits < 0
            || (leg.debits == 0) == (leg.credits == 0)
        {
            return Err(invalid("derived elimination leg is not canonical"));
        }
        debits = add(debits, leg.debits)?;
        credits = add(credits, leg.credits)?;
    }
    if debits != credits {
        return Err(invalid("derived elimination does not balance"));
    }
    Ok(entry)
}

fn pair_elimination(pair: &ConsolidationPair) -> Result<ConsolidationElimination, ReportError> {
    let net_sum = add(pair.entity_a_net, pair.entity_b_net)?;
    let mut legs = Vec::with_capacity(if pair.difference_leg.is_some() { 3 } else { 2 });
    reversing(
        &mut legs,
        pair.entity_a,
        pair.account_a,
        pair.unit_id,
        pair.entity_a_net,
    )?;
    reversing(
        &mut legs,
        pair.entity_b,
        pair.account_b,
        pair.unit_id,
        pair.entity_b_net,
    )?;
    match pair.difference_leg {
        None => {
            if pair.entity_a_net == 0 || net_sum != 0 {
                return Err(invalid("declared pair is not nonzero and reciprocal"));
            }
        }
        Some((diff_acct, diff_delta)) => {
            if diff_delta == 0 || net_sum != diff_delta {
                return Err(invalid(
                    "declared pair difference leg does not match endpoint residual",
                ));
            }
            reversing(
                &mut legs,
                pair.entity_a,
                diff_acct,
                pair.unit_id,
                negate(diff_delta)?,
            )?;
        }
    }
    balanced(ConsolidationElimination {
        code: format!("ELIM-IC-DECLARED-{}-U{}", pair.pair_key, pair.unit_id),
        description: format!(
            "Eliminate intercompany pair `{}` between {} and {}",
            pair.pair_key,
            entity_hex(&pair.entity_a),
            entity_hex(&pair.entity_b),
        ),
        unit_id: pair.unit_id,
        legs,
    })
}

fn group_elimination(
    source: &Nets,
    schema: &impl Chart,
    accounts: &BTreeSet<u128>,
    unit: u32,
    activity: bool,
) -> Result<Option<ConsolidationElimination>, ReportError> {
    let mut legs = Vec::new();
    // Separate balance-sheet and earnings categories prevent a one-sided
    // intercompany sale's receivable and revenue from cancelling each other.
    let categories: &[bool] = if activity { &[false] } else { &[true, false] };
    for &balance_sheet in categories {
        let mut residual = 0;
        for &(entity, account, net) in source.units.get(&unit).map_or(&[][..], Vec::as_slice) {
            if net == 0
                || !accounts.contains(&account)
                || matches!(schema.account(account)?.account_type, 1 | 2) != balance_sheet
            {
                continue;
            }
            residual = add(residual, net)?;
            reversing(&mut legs, entity, account, unit, net)?;
        }
        if residual != 0 {
            return Err(invalid(
                "intercompany balances or transactions do not match by category and unit",
            ));
        }
    }
    if legs.is_empty() {
        return Ok(None);
    }
    balanced(ConsolidationElimination {
        code: format!("ELIM-IC-GROUP-U{unit}"),
        description: format!(
            "Eliminate the group's intercompany balances and transactions in unit {unit}"
        ),
        unit_id: unit,
        legs,
    })
    .map(Some)
}

fn earnings_allocation(
    link: &Ownership,
    unit: u32,
    share: i128,
    what: &str,
) -> Result<ConsolidationElimination, ReportError> {
    let (Some(nci), Some(income)) = (link.nci, link.nci_income) else {
        return Err(invalid(
            "a nonzero earnings allocation requires both NCI roles",
        ));
    };
    let sub = entity_hex(&link.subsidiary);
    let mut legs = Vec::with_capacity(2);
    reversing(&mut legs, link.subsidiary, income, unit, negate(share)?)?;
    reversing(&mut legs, link.subsidiary, nci, unit, share)?;
    balanced(ConsolidationElimination {
        code: format!("ELIM-NCI-{sub}-U{unit}"),
        description: format!(
            "Allocate the noncontrolling interest's share of subsidiary {sub}'s {what} ({} bps owned)",
            link.bps
        ),
        unit_id: unit,
        legs,
    })
}

/// The unit and original reserve account remain distinct at every ownership
/// level. A child's capital was already eliminated against the parent's
/// investment; it must never enter this propagation a second time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AttributionBucket {
    Earnings,
    Reserve(u128),
}

type Attributions = BTreeMap<(Entity, u32, AttributionBucket), i128>;

// Same accounting workload bound as max_consolidation_nci_attribution_cells.
// This counter covers both stock and period activity, including buckets that
// cancel to zero, and is independent of any producer-supplied work claim.
const MAX_NCI_ATTRIBUTION_CELLS: usize = 2_000_000;

/// Resolve the graph without recursion, then order child allocations before
/// their parents. Siblings have a fixed identity order, so signed checked
/// accumulation and per-link rounding are reproducible.
fn attribution_order<'a>(
    members: &BTreeMap<String, Entity>,
    ownership: &'a [Ownership],
) -> Result<Vec<&'a Ownership>, ReportError> {
    let entities: BTreeSet<_> = members.values().copied().collect();
    if entities.len() != members.len() {
        return Err(invalid("consolidation members have duplicate identities"));
    }
    let mut parent_of = BTreeMap::new();
    let mut children: BTreeMap<Entity, BTreeSet<Entity>> = BTreeMap::new();
    for link in ownership {
        if !entities.contains(&link.parent)
            || !entities.contains(&link.subsidiary)
            || link.parent == link.subsidiary
            || !(1..=10_000).contains(&link.bps)
        {
            return Err(invalid(
                "invalid consolidation ownership endpoints or share",
            ));
        }
        if parent_of.insert(link.subsidiary, link.parent).is_some() {
            return Err(invalid(
                "a subsidiary requires exactly one active group parent",
            ));
        }
        children
            .entry(link.parent)
            .or_default()
            .insert(link.subsidiary);
    }
    let mut ready: BTreeSet<_> = entities
        .iter()
        .filter(|entity| !parent_of.contains_key(*entity))
        .map(|entity| (0_usize, *entity))
        .collect();
    let mut depths = BTreeMap::new();
    while let Some((depth, entity)) = ready.pop_first() {
        if depths.insert(entity, depth).is_some() {
            return Err(invalid("ownership contains a cycle"));
        }
        for &child in children.get(&entity).into_iter().flatten() {
            ready.insert((depth + 1, child));
        }
    }
    if depths.len() != entities.len() {
        return Err(invalid("ownership contains a cycle"));
    }
    let mut order: Vec<_> = ownership.iter().collect();
    order.sort_by_key(|link| {
        (
            std::cmp::Reverse(depths[&link.subsidiary]),
            link.parent,
            link.subsidiary,
        )
    });
    Ok(order)
}

/// Independently allocate only existing source buckets. Each edge rounds its
/// controlling share once; the exact remainder belongs to that edge's NCI.
/// Multiplying ownership percentages first would both misallocate intermediate
/// earnings and change the rounding law for small amounts.
fn attribute(
    source: &Nets,
    schema: &impl Chart,
    order: &[&Ownership],
    include_reserves: bool,
    work: &mut usize,
) -> Result<Attributions, ReportError> {
    let links: BTreeMap<_, _> = order.iter().map(|link| (link.subsidiary, *link)).collect();
    let mut basis: BTreeMap<Entity, BTreeMap<(u32, AttributionBucket), i128>> = BTreeMap::new();
    for (&(entity, account, unit), &net) in &source.cells {
        let Some(link) = links.get(&entity) else {
            continue;
        };
        let bucket = match schema.account(account)?.account_type {
            4 | 5 => AttributionBucket::Earnings,
            3 if include_reserves
                && !link.capital.contains(&account)
                && link.nci != Some(account) =>
            {
                AttributionBucket::Reserve(account)
            }
            _ => continue,
        };
        let value = basis
            .entry(entity)
            .or_default()
            .entry((unit, bucket))
            .or_default();
        *value = add(*value, negate(net)?)?;
    }
    let mut shares = Attributions::new();
    for link in order {
        let Some(buckets) = basis.remove(&link.subsidiary) else {
            continue;
        };
        for ((unit, bucket), amount) in buckets {
            *work = work
                .checked_add(1)
                .ok_or_else(|| invalid("NCI work overflow"))?;
            if *work > MAX_NCI_ATTRIBUTION_CELLS {
                return Err(super::failed(
                    "bounded_input",
                    "consolidation NCI attribution exceeds two million cells",
                ));
            }
            let controlling = controlling_share(amount, link.bps)?;
            let minority = subtract(amount, controlling)?;
            if minority != 0 {
                shares.insert((link.subsidiary, unit, bucket), minority);
            }
            if controlling != 0 && links.contains_key(&link.parent) {
                let value = basis
                    .entry(link.parent)
                    .or_default()
                    .entry((unit, bucket))
                    .or_default();
                *value = add(*value, controlling)?;
            }
        }
    }
    Ok(shares)
}

fn reserves_allocation(
    shares: &Attributions,
    link: &Ownership,
    unit: u32,
) -> Result<Option<(ConsolidationElimination, i128)>, ReportError> {
    let mut legs = Vec::new();
    let mut total = 0;
    let first = (link.subsidiary, unit, AttributionBucket::Reserve(0));
    let last = (link.subsidiary, unit, AttributionBucket::Reserve(u128::MAX));
    for (&(_, _, bucket), &share) in shares.range(first..=last) {
        let AttributionBucket::Reserve(account) = bucket else {
            continue;
        };
        reversing(&mut legs, link.subsidiary, account, unit, negate(share)?)?;
        total = add(total, share)?;
    }
    if legs.is_empty() {
        return Ok(None);
    }
    let nci = link
        .nci
        .ok_or_else(|| invalid("reserve allocations require an NCI equity account"))?;
    reversing(&mut legs, link.subsidiary, nci, unit, total)?;
    let sub = entity_hex(&link.subsidiary);
    let entry = balanced(ConsolidationElimination {
        code: format!("ELIM-NCI-RES-{sub}-U{unit}"),
        description: format!(
            "Reclassify the noncontrolling interest's share of subsidiary {sub}'s reserves ({} bps owned)",
            link.bps
        ),
        unit_id: unit,
        legs,
    })?;
    Ok(Some((entry, total)))
}

fn with_eliminations(
    source: &Balances,
    eliminations: &[ConsolidationElimination],
) -> Result<Totals, ReportError> {
    let mut totals = Totals::new();
    for (&(_, account, unit), &(debits, credits)) in source {
        let value = totals.entry((account, unit)).or_default();
        value.0 = add(value.0, debits)?;
        value.1 = add(value.1, credits)?;
    }
    for entry in eliminations {
        apply(&mut totals, entry)?;
    }
    Ok(totals)
}

pub(super) fn apply(
    totals: &mut Totals,
    entry: &ConsolidationElimination,
) -> Result<(), ReportError> {
    for leg in &entry.legs {
        let value = totals.entry((leg.account_id, leg.unit_id)).or_default();
        value.0 = add(value.0, leg.debits)?;
        value.1 = add(value.1, leg.credits)?;
    }
    Ok(())
}

fn eliminated(
    totals: &Totals,
    schema: &impl Chart,
    intercompany: &BTreeSet<u128>,
    units: &[u32],
    activity: bool,
) -> Result<(), ReportError> {
    for &account in intercompany {
        if activity && !matches!(schema.account(account)?.account_type, 4 | 5) {
            continue;
        }
        for &unit in units {
            if totals
                .get(&(account, unit))
                .is_some_and(|(debits, credits)| debits != credits)
            {
                return Err(invalid("an intercompany account remains after elimination"));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn derive(
    schema: &impl Chart,
    units: &[u32],
    members: &BTreeMap<String, Entity>,
    ownership: &[Ownership],
    intercompany: &BTreeSet<u128>,
    stock: &Balances,
    activity: &Balances,
    stock_pairs: &[ConsolidationPair],
    income_pairs: &[ConsolidationPair],
) -> Result<Calculation, ReportError> {
    let stock_nets = Nets::new(stock)?;
    let activity_nets = Nets::new(activity)?;
    let stock_residual = (!stock_pairs.is_empty())
        .then(|| stock_nets.without_pairs(stock_pairs))
        .transpose()?;
    let activity_residual = (!income_pairs.is_empty())
        .then(|| activity_nets.without_pairs(income_pairs))
        .transpose()?;
    let order = attribution_order(members, ownership)?;
    let mut nci_adjusted_cells: Option<BTreeMap<(Entity, u128, u32), i128>> = None;
    for link in ownership {
        let Some(alloc) = &link.acquisition_allocation else {
            continue;
        };
        if !units.contains(&alloc.unit_id) {
            return Err(invalid(
                "acquisition allocation unit is outside the consolidation unit universe",
            ));
        }
        if alloc.evidence_oid == [0; 32]
            || alloc.consideration_mantissa <= 0
            || alloc.historical_equity_mantissa <= 0
            || alloc.goodwill_mantissa < 0
            || alloc.parent != link.parent
            || alloc.subsidiary != link.subsidiary
            || alloc.ownership_bps != link.bps
        {
            return Err(invalid("invalid acquisition allocation metadata"));
        }
        if let Some(gw_acct) = alloc.goodwill_account_id {
            let acct = schema
                .account(gw_acct)
                .map_err(|_| invalid("goodwill account is unknown"))?;
            if !acct.is_leaf || acct.account_type != 1 {
                return Err(invalid("goodwill account must be an Asset leaf account"));
            }
        } else if alloc.goodwill_mantissa > 0 {
            return Err(invalid("positive goodwill requires goodwill_account_id"));
        }
        for comp in &alloc.components {
            if !matches!(comp.side, 0 | 1)
                || comp.mantissa <= 0
                || comp.label.trim().is_empty()
                || (comp.entity_id != link.parent && comp.entity_id != link.subsidiary)
            {
                return Err(invalid("invalid acquisition allocation component"));
            }
            let acct = schema
                .account(comp.account_id)
                .map_err(|_| invalid("acquisition allocation component account is unknown"))?;
            if !acct.is_leaf
                || comp.account_id == link.investment
                || link.capital.contains(&comp.account_id)
                || link.nci == Some(comp.account_id)
                || alloc.goodwill_account_id == Some(comp.account_id)
            {
                return Err(invalid(
                    "acquisition allocation component account must be a non-overlapping leaf",
                ));
            }
            if link.bps < 10_000 && comp.entity_id == link.subsidiary && acct.account_type == 3 {
                let adjusted = nci_adjusted_cells.get_or_insert_with(|| stock_nets.cells.clone());
                let delta = if comp.side == 0 {
                    comp.mantissa
                } else {
                    negate(comp.mantissa)?
                };
                let cell = adjusted
                    .entry((comp.entity_id, comp.account_id, alloc.unit_id))
                    .or_default();
                *cell = add(*cell, delta)?;
            }
        }
    }
    let adjusted_stock_nets = nci_adjusted_cells.map(Nets::from_cells);
    let mut attribution_work = 0;
    let stock_shares = attribute(
        adjusted_stock_nets.as_ref().unwrap_or(&stock_nets),
        schema,
        &order,
        true,
        &mut attribution_work,
    )?;
    let activity_shares = attribute(&activity_nets, schema, &order, false, &mut attribution_work)?;
    let mut eliminations = stock_pairs
        .iter()
        .map(pair_elimination)
        .collect::<Result<Vec<_>, _>>()?;
    for &unit in units {
        if let Some(entry) = group_elimination(
            stock_residual.as_ref().unwrap_or(&stock_nets),
            schema,
            intercompany,
            unit,
            false,
        )? {
            eliminations.push(entry);
        }
    }
    let mut expected_investments: BTreeMap<(Entity, u128, u32), i128> = BTreeMap::new();
    let mut recognized = BTreeMap::<u32, i128>::new();
    let mut allocated = BTreeMap::<u32, i128>::new();
    let mut eliminated_capital = BTreeMap::<u32, i128>::new();
    for link in ownership {
        for &unit in units {
            expected_investments
                .entry((link.parent, link.investment, unit))
                .or_default();
            let mut capital = 0;
            let mut legs = Vec::new();
            for &account in &link.capital {
                let net = stock_nets.cell(link.subsidiary, account, unit);
                capital = add(capital, negate(net)?)?;
                reversing(&mut legs, link.subsidiary, account, unit, net)?;
            }
            let mut allocations = Vec::new();
            if link.bps < 10_000 {
                if let Some((entry, share)) = reserves_allocation(&stock_shares, link, unit)? {
                    let nci = recognized.entry(unit).or_default();
                    *nci = add(*nci, share)?;
                    let debit = allocated.entry(unit).or_default();
                    *debit = subtract(*debit, share)?;
                    allocations.push(entry);
                }
                let share = stock_shares
                    .get(&(link.subsidiary, unit, AttributionBucket::Earnings))
                    .copied()
                    .unwrap_or(0);
                if share != 0 {
                    allocations.push(earnings_allocation(link, unit, share, "unclosed earnings")?);
                    let nci = recognized.entry(unit).or_default();
                    *nci = add(*nci, share)?;
                    let debit = allocated.entry(unit).or_default();
                    *debit = subtract(*debit, share)?;
                }
            }
            let active_alloc = link
                .acquisition_allocation
                .as_ref()
                .filter(|alloc| alloc.unit_id == unit);
            if legs.is_empty() && active_alloc.is_none() {
                eliminations.extend(allocations);
                continue;
            }
            let controlling = controlling_share(capital, link.bps)?;
            let minority = subtract(capital, controlling)?;
            let mut extra_equity_impact = 0;
            let eliminated_investment = if let Some(alloc) = active_alloc {
                if capital != alloc.historical_equity_mantissa {
                    return Err(invalid(
                        "acquisition allocation historical equity disagrees with live contributed capital",
                    ));
                }
                let mut ordered_components: Vec<&AcquisitionComponent> =
                    alloc.components.iter().collect();
                ordered_components.sort_by(|a, b| {
                    a.entity_id
                        .cmp(&b.entity_id)
                        .then(a.account_id.cmp(&b.account_id))
                        .then(a.side.cmp(&b.side))
                        .then(a.label.cmp(&b.label))
                });
                let mut components_net_debit = 0;
                for comp in ordered_components {
                    let signed_debit = if comp.side == 0 {
                        legs.push(ConsolidationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id: unit,
                            debits: comp.mantissa,
                            credits: 0,
                        });
                        comp.mantissa
                    } else {
                        legs.push(ConsolidationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id: unit,
                            debits: 0,
                            credits: comp.mantissa,
                        });
                        negate(comp.mantissa)?
                    };
                    components_net_debit = add(components_net_debit, signed_debit)?;
                    if matches!(schema.account(comp.account_id)?.account_type, 3..=5) {
                        extra_equity_impact = add(extra_equity_impact, negate(signed_debit)?)?;
                    }
                }
                let excess = subtract(alloc.consideration_mantissa, controlling)?;
                let allocated = add(components_net_debit, alloc.goodwill_mantissa)?;
                if allocated != excess {
                    return Err(invalid(
                        "acquisition allocation components and goodwill do not reconcile consideration minus controlling capital",
                    ));
                }
                if alloc.goodwill_mantissa > 0 {
                    let gw_acct = alloc
                        .goodwill_account_id
                        .ok_or_else(|| invalid("positive goodwill requires goodwill_account_id"))?;
                    legs.push(ConsolidationLeg {
                        entity_id: link.parent,
                        account_id: gw_acct,
                        unit_id: unit,
                        debits: alloc.goodwill_mantissa,
                        credits: 0,
                    });
                }
                alloc.consideration_mantissa
            } else {
                controlling
            };
            let expected = expected_investments
                .get_mut(&(link.parent, link.investment, unit))
                .ok_or_else(|| invalid("investment expectation is absent"))?;
            *expected = add(*expected, eliminated_investment)?;
            reversing(
                &mut legs,
                link.parent,
                link.investment,
                unit,
                eliminated_investment,
            )?;
            if minority != 0 {
                let nci = link
                    .nci
                    .ok_or_else(|| invalid("capital allocation requires an NCI equity account"))?;
                reversing(&mut legs, link.subsidiary, nci, unit, minority)?;
                let recognized = recognized.entry(unit).or_default();
                *recognized = add(*recognized, minority)?;
            }
            let eliminated = eliminated_capital.entry(unit).or_default();
            *eliminated = add(subtract(*eliminated, capital)?, extra_equity_impact)?;
            let sub = entity_hex(&link.subsidiary);
            eliminations.push(balanced(ConsolidationElimination {
                code: format!("ELIM-EQ-{sub}-U{unit}"),
                description: format!(
                    "Eliminate investment in subsidiary {sub} ({} bps) against subsidiary equity",
                    link.bps
                ),
                unit_id: unit,
                legs,
            })?);
            eliminations.extend(allocations);
        }
    }
    for ((parent, account, unit), expected) in expected_investments {
        if stock_nets.cell(parent, account, unit) != expected {
            return Err(invalid(
                "parent investment differs from the controlling shares of contributed capital",
            ));
        }
    }
    let consolidated_stock = with_eliminations(stock, &eliminations)?;
    eliminated(&consolidated_stock, schema, intercompany, units, false)?;
    let mut income_eliminations = income_pairs
        .iter()
        .map(pair_elimination)
        .collect::<Result<Vec<_>, _>>()?;
    for &unit in units {
        if let Some(entry) = group_elimination(
            activity_residual.as_ref().unwrap_or(&activity_nets),
            schema,
            intercompany,
            unit,
            true,
        )? {
            income_eliminations.push(entry);
        }
    }
    for link in ownership.iter().filter(|link| link.bps < 10_000) {
        for &unit in units {
            let share = activity_shares
                .get(&(link.subsidiary, unit, AttributionBucket::Earnings))
                .copied()
                .unwrap_or(0);
            if share != 0 {
                income_eliminations.push(earnings_allocation(
                    link,
                    unit,
                    share,
                    "earnings for the period",
                )?);
            }
        }
    }
    let consolidated_activity = with_eliminations(activity, &income_eliminations)?;
    eliminated(&consolidated_activity, schema, intercompany, units, true)?;
    let subsidiaries: BTreeSet<_> = ownership.iter().map(|link| link.subsidiary).collect();
    let mut equity = Vec::with_capacity(units.len());
    for &unit in units {
        let mut parent_total = super::statement::Sum::default();
        let mut subsidiary_total = super::statement::Sum::default();
        for &entity in members.values() {
            let total = stock_nets.credit(schema, entity, unit, &[3, 4, 5])?;
            let sum = if subsidiaries.contains(&entity) {
                &mut subsidiary_total
            } else {
                &mut parent_total
            };
            sum.add(total, false)
                .ok_or_else(|| invalid("member equity total overflow"))?;
        }
        let parent_total = parent_total
            .value()
            .ok_or_else(|| invalid("parent equity total overflow"))?;
        let subsidiary_total = subsidiary_total
            .value()
            .ok_or_else(|| invalid("subsidiary equity total overflow"))?;
        let mut intercompany_effect = 0;
        for entry in eliminations
            .iter()
            .filter(|entry| entry.unit_id == unit && entry.code.starts_with("ELIM-IC-"))
        {
            for leg in &entry.legs {
                if matches!(schema.account(leg.account_id)?.account_type, 3..=5) {
                    intercompany_effect =
                        add(intercompany_effect, subtract(leg.credits, leg.debits)?)?;
                }
            }
        }
        let nci = recognized.get(&unit).copied().unwrap_or(0);
        let elimination = add(
            add(
                eliminated_capital.get(&unit).copied().unwrap_or(0),
                intercompany_effect,
            )?,
            allocated.get(&unit).copied().unwrap_or(0),
        )?;
        let consolidated = add(add(add(parent_total, subsidiary_total)?, elimination)?, nci)?;
        equity.push(ConsolidationEquity {
            unit_id: unit,
            parent_total_equity: parent_total,
            subsidiaries_total_equity: subsidiary_total,
            equity_eliminations: elimination,
            non_controlling_interest_equity: nci,
            controlling_interest_equity: subtract(consolidated, nci)?,
            consolidated_total_equity: consolidated,
        });
    }
    Ok(Calculation {
        stock: consolidated_stock,
        activity: consolidated_activity,
        eliminations,
        income_eliminations,
        equity,
    })
}

#[cfg(test)]
mod tests {
    use super::super::AcquisitionAllocation;
    use super::super::metadata;
    use super::*;

    fn declared_fee(key: &str, amount: i128) -> ConsolidationPair {
        ConsolidationPair {
            pair_key: key.into(),
            kind: super::super::ConsolidationPairKind::RevenueExpense,
            unit_id: 0,
            entity_a: [1; 16],
            account_a: 5,
            entity_a_net: -amount,
            entity_b: [2; 16],
            account_b: 6,
            entity_b_net: amount,
            difference_leg: None,
        }
    }

    #[test]
    fn declared_fees_preserve_external_balances_and_leave_only_role_residuals() {
        let (parent, sub) = ([1; 16], [2; 16]);
        let members = BTreeMap::from([("P".into(), parent), ("S".into(), sub)]);
        let stock = BTreeMap::from([
            ((parent, 1, 0), (165, 0)),
            ((parent, 5, 0), (0, 165)),
            ((sub, 1, 0), (0, 165)),
            ((sub, 6, 0), (165, 0)),
        ]);
        let pairs = [declared_fee("fee-1", 100), declared_fee("fee-2", 25)];
        let ordinary = derive(
            &schema(),
            &[0],
            &members,
            &[],
            &BTreeSet::new(),
            &stock,
            &stock,
            &pairs,
            &pairs,
        )
        .unwrap();
        assert_eq!(ordinary.eliminations.len(), 2);
        assert_eq!(ordinary.income_eliminations.len(), 2);
        assert_eq!(ordinary.stock[&(5, 0)], (125, 165));
        assert_eq!(ordinary.stock[&(6, 0)], (165, 125));
        assert_eq!(ordinary.activity, ordinary.stock);
        assert_eq!(ordinary.equity[0].consolidated_total_equity, 0);
        assert_eq!(ordinary.eliminations[0].code, "ELIM-IC-DECLARED-fee-1-U0");

        let roles = derive(
            &schema(),
            &[0],
            &members,
            &[],
            &BTreeSet::from([5, 6]),
            &stock,
            &stock,
            &pairs,
            &pairs,
        )
        .unwrap();
        assert_eq!(roles.eliminations.len(), 3);
        assert_eq!(roles.income_eliminations.len(), 3);
        assert_eq!(roles.stock[&(5, 0)], (165, 165));
        assert_eq!(roles.stock[&(6, 0)], (165, 165));
        assert_eq!(roles.activity, roles.stock);
        let residual = roles.eliminations.last().unwrap();
        assert_eq!(residual.code, "ELIM-IC-GROUP-U0");
        assert_eq!(
            residual
                .legs
                .iter()
                .map(|leg| (leg.debits, leg.credits))
                .collect::<Vec<_>>(),
            [(40, 0), (0, 40)]
        );
    }

    #[test]
    fn zero_stock_keeps_the_later_periods_signed_declared_reversal() {
        let (parent, sub) = ([1; 16], [2; 16]);
        let members = BTreeMap::from([("P".into(), parent), ("S".into(), sub)]);
        let stock = BTreeMap::from([
            ((parent, 1, 0), (100, 100)),
            ((parent, 5, 0), (100, 100)),
            ((sub, 1, 0), (100, 100)),
            ((sub, 6, 0), (100, 100)),
        ]);
        let activity = BTreeMap::from([
            ((parent, 1, 0), (0, 100)),
            ((parent, 5, 0), (100, 0)),
            ((sub, 1, 0), (100, 0)),
            ((sub, 6, 0), (0, 100)),
        ]);
        let result = derive(
            &schema(),
            &[0],
            &members,
            &[],
            &BTreeSet::new(),
            &stock,
            &activity,
            &[],
            &[declared_fee("fee-reversed", -100)],
        )
        .unwrap();
        assert!(result.eliminations.is_empty());
        assert_eq!(result.income_eliminations.len(), 1);
        assert_eq!(result.activity[&(5, 0)], (100, 100));
        assert_eq!(result.activity[&(6, 0)], (100, 100));
        assert_eq!(
            result.income_eliminations[0]
                .legs
                .iter()
                .map(|leg| (leg.account_id, leg.debits, leg.credits))
                .collect::<Vec<_>>(),
            [(5, 0, 100), (6, 100, 0)]
        );
    }

    #[test]
    fn signed_nci_rounding_has_exact_ties_and_full_width_intermediates() {
        for (amount, bps, expected) in [
            (5, 5_000, 2),
            (7, 5_000, 4),
            (-5, 5_000, -2),
            (-7, 5_000, -4),
            (101, 8_000, 81),
            (-101, 8_000, -81),
            (i128::MAX, 10_000, i128::MAX),
            (i128::MIN, 10_000, i128::MIN),
            (i128::MIN, 5_000, i128::MIN / 2),
        ] {
            assert_eq!(controlling_share(amount, bps).unwrap(), expected);
            assert_eq!(
                add(expected, minority_share(amount, bps).unwrap()).unwrap(),
                amount
            );
        }
        for amount in -257i128..=257 {
            for bps in [1u16, 2_500, 3_333, 5_000, 8_000, 9_999, 10_000] {
                let product = amount.abs() * i128::from(bps);
                let quotient = product / 10_000;
                let remainder = product % 10_000;
                let expected = (quotient
                    + i128::from(remainder > 5_000 || remainder == 5_000 && quotient % 2 != 0))
                    * amount.signum();
                assert_eq!(controlling_share(amount, bps).unwrap(), expected);
            }
        }
    }

    fn schema() -> metadata::Schema {
        let mut schema = metadata::Schema::default();
        for (id, code, kind) in [
            (1, "cash", 1),
            (2, "investment", 1),
            (3, "capital", 3),
            (4, "reserve", 3),
            (5, "revenue", 4),
            (6, "expense", 5),
            (7, "nci", 3),
            (8, "nci_income", 5),
        ] {
            schema.accounts.insert(
                id,
                metadata::Account {
                    code: code.into(),
                    name: code.into(),
                    account_type: kind,
                    normal_balance: u8::from(matches!(kind, 2..=4)),
                    is_leaf: true,
                    unit_policy: -1,
                    limit: None,
                    created_at: 1,
                },
            );
        }
        schema
    }

    #[test]
    fn shared_investment_is_proved_against_all_subsidiaries_together() {
        let (parent, first, second) = ([1; 16], [2; 16], [3; 16]);
        let members = BTreeMap::from([
            ("P".into(), parent),
            ("S".into(), first),
            ("T".into(), second),
        ]);
        let stock = BTreeMap::from([
            ((parent, 1, 0), (850, 0)),
            ((parent, 2, 0), (150, 0)),
            ((parent, 3, 0), (0, 1_000)),
            ((first, 1, 0), (100, 0)),
            ((first, 3, 0), (0, 100)),
            ((second, 1, 0), (50, 0)),
            ((second, 3, 0), (0, 50)),
        ]);
        let links: Vec<_> = [first, second]
            .into_iter()
            .map(|subsidiary| Ownership {
                parent,
                subsidiary,
                bps: 10_000,
                investment: 2,
                capital: vec![3],
                nci: None,
                nci_income: None,
                acquisition_allocation: None,
            })
            .collect();
        let result = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &stock,
            &Balances::new(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(result.eliminations.len(), 2);
        assert_eq!(result.stock[&(2, 0)], (150, 150));
        assert_eq!(result.equity[0].consolidated_total_equity, 1_000);
        let mut false_basis = stock;
        false_basis.insert((parent, 2, 0), (149, 0));
        false_basis.insert((parent, 1, 0), (851, 0));
        let error = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &false_basis,
            &Balances::new(),
            &[],
            &[],
        )
        .err()
        .unwrap();
        assert!(error.detail.contains("parent investment"));
    }

    #[test]
    fn reserves_and_signed_losses_keep_stock_nci_separate_from_period_income() {
        let (parent, sub) = ([1; 16], [2; 16]);
        let members = BTreeMap::from([("P".into(), parent), ("S".into(), sub)]);
        let stock = BTreeMap::from([
            ((parent, 1, 0), (920, 0)),
            ((parent, 2, 0), (80, 0)),
            ((parent, 3, 0), (0, 1_000)),
            ((sub, 1, 0), (135, 15)),
            ((sub, 3, 0), (0, 100)),
            ((sub, 4, 0), (0, 30)),
            ((sub, 5, 0), (0, 5)),
            ((sub, 6, 0), (15, 0)),
        ]);
        let activity = BTreeMap::from([((sub, 1, 0), (0, 15)), ((sub, 6, 0), (15, 0))]);
        let links = [Ownership {
            parent,
            subsidiary: sub,
            bps: 8_000,
            investment: 2,
            capital: vec![3],
            nci: Some(7),
            nci_income: Some(8),
            acquisition_allocation: None,
        }];
        let result = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &stock,
            &activity,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(result.eliminations.len(), 3);
        assert_eq!(
            result.eliminations[1]
                .legs
                .iter()
                .map(|leg| (leg.account_id, leg.debits, leg.credits))
                .collect::<Vec<_>>(),
            [(4, 6, 0), (7, 0, 6)]
        );
        assert_eq!(
            result.eliminations[2]
                .legs
                .iter()
                .map(|leg| (leg.account_id, leg.debits, leg.credits))
                .collect::<Vec<_>>(),
            [(8, 0, 2), (7, 2, 0)]
        );
        assert_eq!(result.income_eliminations.len(), 1);
        assert_eq!(
            result.income_eliminations[0]
                .legs
                .iter()
                .map(|leg| (leg.account_id, leg.debits, leg.credits))
                .collect::<Vec<_>>(),
            [(8, 0, 3), (7, 3, 0)]
        );
        let equity = &result.equity[0];
        assert_eq!(equity.non_controlling_interest_equity, 24);
        assert_eq!(equity.equity_eliminations, -104);
        assert_eq!(equity.consolidated_total_equity, 1_040);
        assert_eq!(equity.controlling_interest_equity, 1_016);
    }

    fn tiered_links(parent: Entity, sub: Entity, child: Entity) -> Vec<Ownership> {
        [(parent, sub, 8_000), (sub, child, 7_500)]
            .into_iter()
            .map(|(parent, subsidiary, bps)| Ownership {
                parent,
                subsidiary,
                bps,
                investment: 2,
                capital: vec![3],
                nci: Some(7),
                nci_income: Some(8),
                acquisition_allocation: None,
            })
            .collect()
    }

    #[test]
    fn tiered_nci_allocates_descendant_earnings_and_reserves_without_capital_twice() {
        let (parent, sub, child) = ([1; 16], [2; 16], [3; 16]);
        let members =
            BTreeMap::from([("P".into(), parent), ("S".into(), sub), ("T".into(), child)]);
        let stock = BTreeMap::from([
            ((parent, 1, 0), (600, 0)),
            ((parent, 2, 0), (400, 0)),
            ((parent, 3, 0), (0, 1_000)),
            ((sub, 1, 0), (410, 0)),
            ((sub, 2, 0), (150, 0)),
            ((sub, 3, 0), (0, 500)),
            ((sub, 4, 0), (0, 40)),
            ((sub, 5, 0), (0, 20)),
            ((child, 1, 0), (380, 0)),
            ((child, 3, 0), (0, 200)),
            ((child, 4, 0), (0, 80)),
            ((child, 5, 0), (0, 100)),
        ]);
        let activity = BTreeMap::from([
            ((sub, 1, 0), (10, 0)),
            ((sub, 5, 0), (0, 10)),
            ((child, 1, 0), (40, 0)),
            ((child, 5, 0), (0, 40)),
        ]);
        let mut links = tiered_links(parent, sub, child);
        let result = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &stock,
            &activity,
            &[],
            &[],
        )
        .unwrap();
        // Capital: 100 + 50. Reserves: 20 + 20. Unclosed earnings: 25 + 19.
        // Only the child's controlling remainder enters the next split.
        assert_eq!(result.equity[0].non_controlling_interest_equity, 234);
        assert_eq!(result.equity[0].consolidated_total_equity, 1_390);
        assert_eq!(result.equity[0].controlling_interest_equity, 1_156);
        assert_eq!(result.stock[&(2, 0)], (550, 550));
        assert_eq!(result.stock[&(4, 0)], (40, 120));
        assert_eq!(result.stock[&(7, 0)], (0, 234));
        assert_eq!(result.stock[&(8, 0)], (44, 0));
        assert_eq!(result.activity[&(8, 0)], (18, 0));
        assert_eq!(result.activity[&(5, 0)], (0, 50));

        // A wholly owned intermediate introduces no additional minority.
        links[0].bps = 10_000;
        let mut whole_intermediate = stock.clone();
        whole_intermediate.insert((parent, 1, 0), (500, 0));
        whole_intermediate.insert((parent, 2, 0), (500, 0));
        let wholly_owned = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &whole_intermediate,
            &activity,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(wholly_owned.equity[0].non_controlling_interest_equity, 95);
        assert_eq!(wholly_owned.activity[&(8, 0)], (10, 0));

        // Losses follow the same ownership tree and can reduce minority equity.
        links[0].bps = 8_000;
        let mut losses = stock;
        losses.insert((sub, 1, 0), (370, 0));
        losses.insert((sub, 5, 0), (0, 0));
        losses.insert((sub, 6, 0), (20, 0));
        losses.insert((child, 1, 0), (180, 0));
        losses.insert((child, 5, 0), (0, 0));
        losses.insert((child, 6, 0), (100, 0));
        let activity_losses = BTreeMap::from([
            ((sub, 1, 0), (0, 10)),
            ((sub, 6, 0), (10, 0)),
            ((child, 1, 0), (0, 40)),
            ((child, 6, 0), (40, 0)),
        ]);
        let negative = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &losses,
            &activity_losses,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(negative.equity[0].non_controlling_interest_equity, 146);
        assert_eq!(negative.equity[0].consolidated_total_equity, 1_150);
        assert_eq!(negative.equity[0].controlling_interest_equity, 1_004);
        assert_eq!(negative.activity[&(8, 0)], (0, 18));
    }

    #[test]
    fn tiered_nci_rounds_each_direct_edge_and_uses_the_declared_work_bound() {
        // Reverse identity order relative to the hierarchy: source ordering
        // cannot stand in for a topological traversal.
        let (parent, sub, child) = ([3; 16], [2; 16], [1; 16]);
        let members =
            BTreeMap::from([("P".into(), parent), ("S".into(), sub), ("T".into(), child)]);
        let mut links = tiered_links(parent, sub, child);
        links[0].bps = 7_500;
        let stock = BTreeMap::from([((child, 1, 0), (2, 0)), ((child, 5, 0), (0, 2))]);
        let result = derive(
            &schema(),
            &[0],
            &members,
            &links,
            &BTreeSet::new(),
            &stock,
            &stock,
            &[],
            &[],
        )
        .unwrap();
        // HalfEven(2 * .75) = 2 at BOTH edges. Collapsing the ownership to
        // .5625 before rounding would incorrectly leave only 1 for the parent.
        assert!(result.eliminations.is_empty());
        assert!(result.income_eliminations.is_empty());
        assert_eq!(result.equity[0].controlling_interest_equity, 2);
        assert_eq!(result.equity[0].non_controlling_interest_equity, 0);
        let order = attribution_order(&members, &links).unwrap();
        let nets = Nets::new(&stock).unwrap();
        let mut work = MAX_NCI_ATTRIBUTION_CELLS - 2;
        assert!(attribute(&nets, &schema(), &order, true, &mut work).is_ok());
        assert_eq!(work, MAX_NCI_ATTRIBUTION_CELLS);
        let error = attribute(&nets, &schema(), &order, false, &mut work).unwrap_err();
        assert!(error.detail.contains("two million cells"));
    }

    #[test]
    fn tiered_nci_rejects_multiple_parents_cycles_and_unknown_members() {
        let (parent, sub, child) = ([1; 16], [2; 16], [3; 16]);
        let members =
            BTreeMap::from([("P".into(), parent), ("S".into(), sub), ("T".into(), child)]);
        let mut links = tiered_links(parent, sub, child);
        links[1].parent = child;
        links[1].subsidiary = sub;
        assert!(
            attribution_order(&members, &links)
                .err()
                .unwrap()
                .detail
                .contains("one active group parent")
        );
        links[1].parent = sub;
        links[1].subsidiary = parent;
        assert!(
            attribution_order(&members, &links)
                .err()
                .unwrap()
                .detail
                .contains("cycle")
        );
        links[1].subsidiary = [4; 16];
        assert!(attribution_order(&members, &links).is_err());
    }

    #[test]
    fn acquisition_allocations_reconcile_offline_with_and_without_goodwill_and_reject_tamper() {
        let mut s = schema();
        for (id, code, kind) in [(9, "ppe", 1), (10, "dtl", 2), (11, "goodwill", 1)] {
            s.accounts.insert(
                id,
                metadata::Account {
                    code: code.into(),
                    name: code.into(),
                    account_type: kind,
                    normal_balance: u8::from(matches!(kind, 2..=4)),
                    is_leaf: true,
                    unit_policy: -1,
                    limit: None,
                    created_at: 1,
                },
            );
        }
        let (parent, sub) = ([1; 16], [2; 16]);
        let members = BTreeMap::from([("P".into(), parent), ("S".into(), sub)]);
        // Case 1: No-goodwill purchase price mismatch (16558 consideration vs 8088 capital,
        // reconciled via PP&E step-up +8000, pre-acq RE elimination +2470, DTL -2000; 0 goodwill).
        let stock_no_gw = BTreeMap::from([
            ((parent, 1, 0), (3_442, 0)),
            ((parent, 2, 0), (16_558, 0)),
            ((parent, 3, 0), (0, 20_000)),
            ((sub, 9, 0), (10_558, 0)),
            ((sub, 3, 0), (0, 8_088)),
            ((sub, 4, 0), (0, 2_470)),
        ]);
        let alloc_no_gw = AcquisitionAllocation {
            parent,
            subsidiary: sub,
            acquisition_date: 20_000,
            unit_id: 0,
            ownership_bps: 10_000,
            consideration_mantissa: 16_558,
            historical_equity_mantissa: 8_088,
            goodwill_account_id: None,
            goodwill_mantissa: 0,
            components: vec![
                AcquisitionComponent {
                    entity_id: sub,
                    account_id: 9,
                    side: 0,
                    mantissa: 8_000,
                    label: "PP&E fair-value step-up".into(),
                },
                AcquisitionComponent {
                    entity_id: sub,
                    account_id: 4,
                    side: 0,
                    mantissa: 2_470,
                    label: "Pre-acquisition retained earnings".into(),
                },
                AcquisitionComponent {
                    entity_id: sub,
                    account_id: 10,
                    side: 1,
                    mantissa: 2_000,
                    label: "Deferred tax liability".into(),
                },
            ],
            evidence_oid: [0xAB; 32],
        };
        let links_no_gw = [Ownership {
            parent,
            subsidiary: sub,
            bps: 10_000,
            investment: 2,
            capital: vec![3],
            nci: None,
            nci_income: None,
            acquisition_allocation: Some(alloc_no_gw.clone()),
        }];
        let res_no_gw = derive(
            &s,
            &[0],
            &members,
            &links_no_gw,
            &BTreeSet::new(),
            &stock_no_gw,
            &Balances::new(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(res_no_gw.stock[&(2, 0)], (16_558, 16_558));
        assert_eq!(res_no_gw.stock[&(9, 0)], (18_558, 0));
        assert_eq!(res_no_gw.stock[&(10, 0)], (0, 2_000));
        assert_eq!(res_no_gw.stock[&(4, 0)], (2_470, 2_470));
        assert_eq!(res_no_gw.equity[0].consolidated_total_equity, 20_000);

        // Case 2: Certified goodwill (5885 goodwill + 1000 PP&E step-up).
        let stock_gw = BTreeMap::from([
            ((parent, 1, 0), (13_115, 0)),
            ((parent, 2, 0), (16_885, 0)),
            ((parent, 3, 0), (0, 30_000)),
            ((sub, 9, 0), (10_000, 0)),
            ((sub, 3, 0), (0, 10_000)),
        ]);
        let alloc_gw = AcquisitionAllocation {
            parent,
            subsidiary: sub,
            acquisition_date: 20_000,
            unit_id: 0,
            ownership_bps: 10_000,
            consideration_mantissa: 16_885,
            historical_equity_mantissa: 10_000,
            goodwill_account_id: Some(11),
            goodwill_mantissa: 5_885,
            components: vec![AcquisitionComponent {
                entity_id: sub,
                account_id: 9,
                side: 0,
                mantissa: 1_000,
                label: "Identifiable asset step-up".into(),
            }],
            evidence_oid: [0xCD; 32],
        };
        let links_gw = [Ownership {
            parent,
            subsidiary: sub,
            bps: 10_000,
            investment: 2,
            capital: vec![3],
            nci: None,
            nci_income: None,
            acquisition_allocation: Some(alloc_gw.clone()),
        }];
        let res_gw = derive(
            &s,
            &[0],
            &members,
            &links_gw,
            &BTreeSet::new(),
            &stock_gw,
            &Balances::new(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(res_gw.stock[&(2, 0)], (16_885, 16_885));
        assert_eq!(res_gw.stock[&(11, 0)], (5_885, 0));
        assert_eq!(res_gw.stock[&(9, 0)], (11_000, 0));
        assert_eq!(res_gw.equity[0].consolidated_total_equity, 30_000);

        // Negative control: 1-cent imbalance is refused offline.
        let mut tampered = alloc_gw;
        tampered.goodwill_mantissa += 1;
        let bad_links = [Ownership {
            parent,
            subsidiary: sub,
            bps: 10_000,
            investment: 2,
            capital: vec![3],
            nci: None,
            nci_income: None,
            acquisition_allocation: Some(tampered),
        }];
        assert!(
            derive(
                &s,
                &[0],
                &members,
                &bad_links,
                &BTreeSet::new(),
                &stock_gw,
                &Balances::new(),
                &[],
                &[],
            )
            .is_err()
        );
    }
}
