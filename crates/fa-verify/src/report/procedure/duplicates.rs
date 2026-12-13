//! Exact same-day duplicate detection and correction-lineage work accounting.

use super::*;

/// Reconstruct the duplicate procedure's correction relation from authenticated
/// edges. The component inventory gives the native index's work independently:
/// one visit per input, per edge, per node and per undirected adjacency, plus
/// one DFS visit per node of a single-parent tree. Only non-tree components
/// need the ordered directed searches retained by the v1 work contract.
#[derive(Default)]
pub(super) struct DuplicateLineage {
    pub(super) parents: BTreeMap<u128, Vec<u128>>,
    pub(super) components: BTreeMap<u128, u128>,
    pub(super) intervals: BTreeMap<u128, (usize, usize)>,
    pub(super) comparisons: u64,
}

#[derive(Default)]
struct DuplicateGroup {
    members: Vec<u128>,
    trees: BTreeMap<u128, BTreeMap<usize, usize>>,
    graphs: BTreeMap<u128, Vec<u128>>,
}

impl DuplicateLineage {
    pub(super) fn charge(&mut self, count: u64) -> Result<(), ReportError> {
        self.comparisons = self.comparisons.checked_add(count).ok_or_else(|| {
            failed(
                "procedure_arithmetic",
                "duplicate comparison count overflows",
            )
        })?;
        Ok(())
    }

    pub(super) fn new(entries: &[Entry]) -> Result<Self, ReportError> {
        let mut result = Self::default();
        let mut children: BTreeMap<u128, Vec<u128>> = BTreeMap::new();
        result.charge(entries.len() as u64)?;
        for entry in entries {
            result.charge(entry.supersession.len() as u64)?;
            for &(target, _, _) in &entry.supersession {
                result
                    .parents
                    .entry(entry.identity)
                    .or_default()
                    .push(target);
                result.parents.entry(target).or_default();
                children.entry(target).or_default().push(entry.identity);
            }
        }
        let identities: Vec<_> = result.parents.keys().copied().collect();
        for start in identities {
            if result.components.contains_key(&start) {
                continue;
            }
            let mut pending = vec![start];
            result.components.insert(start, start);
            let mut members = Vec::new();
            let mut edges = 0usize;
            let mut single_parent = true;
            while let Some(id) = pending.pop() {
                let parents = &result.parents[&id];
                edges += parents.len();
                single_parent &= parents.len() <= 1;
                let neighbors: Vec<_> = parents
                    .iter()
                    .chain(children.get(&id).into_iter().flatten())
                    .copied()
                    .collect();
                result.charge(1 + neighbors.len() as u64)?;
                members.push(id);
                for neighbor in neighbors {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        result.components.entry(neighbor)
                    {
                        slot.insert(start);
                        pending.push(neighbor);
                    }
                }
            }
            if single_parent && edges == members.len() - 1 {
                let root = members
                    .iter()
                    .copied()
                    .find(|id| result.parents[id].is_empty())
                    .ok_or_else(|| failed("procedure_lineage", "correction tree has no root"))?;
                result.charge(members.len() as u64)?;
                let mut pending = vec![(root, false)];
                let mut clock = 0usize;
                while let Some((id, closing)) = pending.pop() {
                    if closing {
                        result
                            .intervals
                            .get_mut(&id)
                            .ok_or_else(|| {
                                failed("procedure_lineage", "correction interval has no opening")
                            })?
                            .1 = clock;
                    } else {
                        result.intervals.insert(id, (clock, clock));
                        clock += 1;
                        pending.push((id, true));
                        pending.extend(
                            children
                                .get(&id)
                                .into_iter()
                                .flatten()
                                .map(|&child| (child, false)),
                        );
                    }
                }
            }
        }
        Ok(result)
    }

    pub(super) fn reaches(&mut self, from: u128, to: u128) -> Result<bool, ReportError> {
        let mut pending = vec![from];
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            self.charge(1)?;
            if id == to {
                return Ok(true);
            }
            if seen.insert(id) {
                self.charge(self.parents[&id].len() as u64)?;
                pending.extend(self.parents[&id].iter().copied());
            }
        }
        Ok(false)
    }

    fn select(&mut self, id: u128, group: &mut DuplicateGroup) -> Result<bool, ReportError> {
        let Some(&component) = self.components.get(&id) else {
            return Ok(true);
        };
        if let Some(&(start, end)) = self.intervals.get(&id) {
            self.charge(2)?;
            let accepted = group.trees.entry(component).or_default();
            if accepted
                .range(..=start)
                .next_back()
                .is_some_and(|(_, &end)| end > start)
                || accepted
                    .range(start..)
                    .next()
                    .is_some_and(|(&next, _)| next < end)
            {
                return Ok(false);
            }
            accepted.insert(start, end);
        } else {
            let accepted = group.graphs.entry(component).or_default();
            for &previous in accepted.iter() {
                self.charge(1)?;
                if self.reaches(previous, id)? || self.reaches(id, previous)? {
                    return Ok(false);
                }
            }
            accepted.push(id);
        }
        Ok(true)
    }
}

pub(super) fn exact_duplicates(
    entries: &[Entry],
    live: &[&Entry],
) -> Result<(Vec<VerifiedProcedureFinding>, u64, u64), ReportError> {
    type Key = (Vec<(u128, u8, u32, i128)>, i32);
    let mut groups: BTreeMap<Key, DuplicateGroup> = BTreeMap::new();
    let mut lineage = DuplicateLineage::new(entries)?;
    let mut leg_count = 0u64;
    for entry in live {
        if entry.legs.len() != entry.leg_accounts.len() {
            return Err(failed(
                "procedure_profile",
                "duplicate leg identities are incomplete",
            ));
        }
        let day = entry.effective.ok_or_else(|| {
            failed(
                "procedure_selection",
                "duplicate posting has no effective date",
            )
        })?;
        let mut legs: Vec<_> = entry
            .legs
            .iter()
            .zip(&entry.leg_accounts)
            .map(|(&(unit, amount), &(account, debit))| (account, u8::from(!debit), unit, amount))
            .collect();
        leg_count = leg_count
            .checked_add(legs.len() as u64)
            .ok_or_else(|| failed("procedure_arithmetic", "duplicate leg count overflows"))?;
        legs.sort_unstable();
        let group = groups.entry((legs, day)).or_default();
        if lineage.select(entry.identity, group)? {
            group.members.push(entry.identity);
        }
    }
    let population = live.len() as u64;
    lineage.charge(population.saturating_mul(u64::from(population.max(1).ilog2())))?;
    let mut findings = Vec::new();
    for mut group in groups
        .into_values()
        .filter(|group| group.members.len() >= 2)
    {
        if findings.len() >= MAX_FINDINGS {
            return Err(failed(
                "bounded_input",
                "duplicate findings exceed the certificate bound",
            ));
        }
        group.members.sort_unstable();
        let count = group.members.len() as u64;
        let suffix = if group.members.len() > MAX_CITES {
            format!(" (the first {MAX_CITES} by entry id cited)")
        } else {
            String::new()
        };
        group.members.truncate(MAX_CITES);
        findings.push(VerifiedProcedureFinding {
            entry: Some(group.members[0]),
            severity: 2,
            statistic: VerifiedProcedureStatistic::DuplicateEntries {
                count,
                entries: group.members,
            },
            population,
            narrative: format!("{count} entries share the same legs and effective date{suffix}"),
        });
    }
    Ok((findings, leg_count, lineage.comparisons))
}
